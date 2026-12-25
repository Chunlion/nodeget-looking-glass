/** The externally tagged wire enums come from NodeGet's ng-task crate. */
export type ToolName = 'curl' | 'nexttrace' | 'mtr' | 'traceroute' | 'dig';
export interface TaskArgs {
  ping:string;
  tcp_ping:string;
  http_ping:string;
  execute:{ cmd:ToolName; args:string[] };
  dns:{domain:string;record_types:('a'|'aaaa')[];dns_server?:string|null};
}
export type TaskKind = keyof TaskArgs;
export type TaskInput<K extends TaskKind = TaskKind> = {[P in K]:{[Q in P]:TaskArgs[P]}}[K];
export interface DnsRecord {record_type:string;time:number;data:string}
export interface TaskValues {ping:number;tcp_ping:number;http_ping:number;execute:string;dns:DnsRecord[]}
/** NodeGet Rust TaskEventResult::Ip(Option<Ipv4Addr>, Option<Ipv6Addr>). */
export type AgentIpResult = [string|null,string|null];
export interface AgentNode {id:string;name:string;lastSeen:number}
export interface NodeGetEnv {
  NODEGET_TOKEN?:string; NODEGET_AGENT_UUIDS?:string; ONLINE_WINDOW_MS?:string;
}
export type NodeGetRpc = (method:string,params:Record<string,unknown>)=>unknown|Promise<unknown>;
