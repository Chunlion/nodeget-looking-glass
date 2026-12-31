/*! @noble/hashes 1.8.0
The MIT License (MIT)

Copyright (c) 2022 Paul Miller (https://paulmillr.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the “Software”), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED “AS IS”, WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

// src/validators.ts
var TargetError = class extends Error {
  status = 400;
};
function invalid(message = "请输入有效的公网 IP 或完整域名。") {
  throw new TargetError(message);
}
var RESOLVERS = Object.freeze(["1.1.1.1", "8.8.8.8", "9.9.9.9", "223.5.5.5", "119.29.29.29"]);
function octets(s) {
  const parts = s.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^(?:0|[1-9][0-9]{0,2})$/.test(p) || +p > 255)) return null;
  return parts.map(Number);
}
function ipv6(s) {
  if (!s.includes(":") || s.length > 45 || /[^0-9a-f:.]/i.test(s)) return null;
  if (s.includes(".")) {
    const cut = s.lastIndexOf(":"), v4 = octets(s.slice(cut + 1));
    if (!v4) return null;
    s = s.slice(0, cut + 1) + (v4[0] * 256 + v4[1]).toString(16) + ":" + (v4[2] * 256 + v4[3]).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves[1] ? halves[1].split(":") : [];
  const count = left.length + right.length;
  if (halves.length === 2 ? count >= 8 : count !== 8) return null;
  if ([...left, ...right].some((p) => !/^[0-9a-f]{1,4}$/i.test(p))) return null;
  return [...left.map((p) => parseInt(p, 16)), ...Array(8 - count).fill(0), ...right.map((p) => parseInt(p, 16))];
}
function compressed(w) {
  let best = -1, size = 1;
  for (let i = 0; i < 8; ) {
    if (w[i] !== 0) {
      i++;
      continue;
    }
    const a = i;
    while (i < 8 && w[i] === 0) i++;
    if (i - a > size) {
      best = a;
      size = i - a;
    }
  }
  const h = w.map((n) => n.toString(16));
  return best < 0 ? h.join(":") : h.slice(0, best).join(":") + "::" + h.slice(best + size).join(":");
}
function canonicalPeer(s) {
  if (typeof s !== "string" || s.length > 45) return null;
  const v4 = octets(s);
  if (v4) return v4.join(".");
  const v6 = ipv6(s);
  if (!v6) return null;
  if (v6.slice(0, 5).every((n) => n === 0) && v6[5] === 65535)
    return [v6[6] >>> 8, v6[6] & 255, v6[7] >>> 8, v6[7] & 255].join(".");
  return compressed(v6);
}
function public4(s) {
  const p = octets(s);
  if (!p) return false;
  const [a, b, c] = p;
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || a === 100 && b >= 64 && b <= 127 || a === 169 && b === 254 || a === 172 && b >= 16 && b <= 31 || a === 192 && (b === 168 || b === 0 && (c === 0 || c === 2) || b === 31 && c === 196 || b === 52 && c === 193 || b === 88 && c === 99 || b === 175 && c === 48) || a === 198 && (b === 18 || b === 19 || b === 51 && c === 100) || a === 203 && b === 0 && c === 113 || s === "168.63.129.16");
}
function public6(s) {
  const w = ipv6(s);
  if (!w || w[0] < 8192 || w[0] >= 16384) return false;
  return !(w[0] === 8193 && (w[1] <= 511 || w[1] === 3512) || w[0] === 8194 || w[0] === 9760 && w[1] === 79 && w[2] === 32768 || w[0] === 16382 || w[0] === 16383 && w[1] < 4096 || (w[4] === 0 || w[4] === 512) && w[5] === 24318);
}
function isPublicIP(s) {
  return typeof s === "string" && s.length <= 45 && (s.includes(":") ? public6(s) : public4(s));
}
var specialDomain = /(?:^|\.)(?:localhost|local|localdomain|internal|intranet|lan|home|corp|arpa|test|invalid|example|onion|alt)$/i;
function asDomain(raw) {
  if (typeof raw !== "string" || raw.length > 253 || raw.length < 3 || !/^[A-Za-z0-9.-]+$/.test(raw)) invalid();
  const host = raw.toLowerCase(), fields = host.split(".");
  if (fields.length < 2 || fields.some((p) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(p)) || !/^[a-z](?:[a-z0-9-]*[a-z0-9])?$/.test(fields[fields.length - 1]) || specialDomain.test(host)) invalid();
  return host;
}
function normalizeHost(raw) {
  if (typeof raw !== "string" || raw.length > 253) invalid();
  if (isPublicIP(raw)) return canonicalPeer(raw);
  if (raw.includes(":") || octets(raw) || /^(?:(?:0x[0-9a-f]+|[0-9]+)\.)*(?:0x[0-9a-f]+|[0-9]+)$/i.test(raw)) invalid();
  return asDomain(raw);
}
function parseAuthority(raw) {
  const r = /^(?:\[([a-fA-F0-9:]+)\]|([a-zA-Z0-9.-]+))(?::([1-9][0-9]{0,4}))?$/.exec(raw);
  if (!r || r[1] && !r[1].includes(":")) invalid();
  const host = normalizeHost(r[1] || r[2]), p = r[3] === void 0 ? void 0 : Number(r[3]);
  if (p !== void 0 && p > 65535) invalid("端口必须是 1–65535 的单个数字。");
  return p === void 0 ? { host } : { host, port: p };
}
function parseHostPort(raw) {
  if (typeof raw !== "string" || raw.length > 270 || /\s/.test(raw)) invalid();
  const { host, port } = parseAuthority(raw);
  if (port === void 0) invalid("请输入 host:port；IPv6 用 [地址]:端口。");
  return { host, port };
}
function parseHttpTarget(raw) {
  if (typeof raw !== "string" || !raw || raw.length > 2048 || !/^[\x21-\x7e]+$/.test(raw)) invalid();
  if (isPublicIP(raw) && raw.includes(":")) raw = "[" + raw + "]";
  const m = /^(?:(https?):\/\/)?([^/?#]+)([/?][A-Za-z0-9._~%:/?=+,-]*)?$/i.exec(raw);
  if (!m) invalid("仅支持 HTTP/HTTPS；不接受用户凭据、片段或特殊字符。");
  const scheme = (m[1] || "https").toLowerCase();
  const target = parseAuthority(m[2]), port = target.port ?? (scheme === "https" ? 443 : 80);
  const suffix = m[3] || "/";
  if (/%(?![\da-f]{2})/i.test(suffix) || /%(?:0[\da-f]|1[\da-f]|7f)/i.test(suffix)) invalid();
  const host = target.host, netloc = host.includes(":") ? "[" + host + "]" : host;
  const url = scheme + "://" + netloc + (target.port !== void 0 ? ":" + port : "") + (suffix.startsWith("?") ? "/" : "") + suffix;
  return { url, host, port, scheme };
}
async function fixedLookup(host, signal) {
  const query = async (type) => {
    const url = "https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(host) + ".&type=" + type;
    const r = await fetch(url, { headers: { accept: "application/dns-json" }, redirect: "error", signal });
    if (!r.ok || r.redirected) invalid("公共 DNS 查询失败，未下发探测。");
    const text = await r.text();
    if (text.length > 32768) invalid("DNS 答案过大。");
    const body2 = JSON.parse(text);
    if (body2.Status !== 0 || body2.TC || body2.Answer !== void 0 && !Array.isArray(body2.Answer)) invalid("DNS 查询不完整，未下发探测。");
    const rows = body2.Answer ?? [];
    if (rows.length > 64) invalid();
    const out = [];
    for (const rr of rows) {
      if (rr.type === 5) asDomain(String(rr.data ?? "").replace(/\.$/, ""));
      if (rr.type !== 1 && rr.type !== 28) continue;
      if (typeof rr.data !== "string" || (rr.type === 1 ? !octets(rr.data) : !ipv6(rr.data))) invalid();
      out.push(rr.data);
    }
    return out;
  };
  return (await Promise.all([query("A"), query("AAAA")])).flat();
}
async function resolvePublic(raw, lookup = fixedLookup) {
  const host = normalizeHost(raw);
  if (isPublicIP(host)) return host;
  const controller = typeof AbortController === "function" ? new AbortController() : void 0;
  let timer;
  try {
    const query = lookup === fixedLookup ? fixedLookup(host, controller?.signal) : lookup(host);
    const answer = await Promise.race([query, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new TargetError("DNS 超时，未下发探测。")), 5e3);
    })]);
    if (!Array.isArray(answer) || answer.length === 0 || answer.length > 128 || !answer.every(isPublicIP)) invalid("DNS 未返回纯公网地址；已阻止探测。");
    return canonicalPeer(answer[0]);
  } catch (e) {
    if (e instanceof TargetError) throw e;
    return invalid("公共 DNS 查询失败，未下发探测。");
  } finally {
    if (timer !== void 0) clearTimeout(timer);
    controller?.abort();
  }
}

// src/nodeget.ts
var messages = {
  CONFIG: "检查 NodeGet Worker 环境配置。",
  TARGET_DENIED: "目标、节点或任务类型未获允许。",
  RPC_DENIED: "NodeGet Token 缺少此次操作所需的权限。",
  IP_DENIED: "NodeGet Token 未授权读取探针公网 IP。",
  RPC_ERROR: "NodeGet 调用失败。",
  BAD_RESPONSE: "NodeGet 返回了不符合接口规范的数据。",
  NODE_OFFLINE: "节点未连接任务通道。",
  QUEUE_FULL: "节点任务队列已满，请稍后再试。",
  NATIVE_DISABLED: "节点未允许此原生诊断任务。",
  EXECUTE_DENIED: "Token 未授权创建 execute 任务。",
  EXECUTE_DISABLED: "当前 Token 或节点未允许执行命令。",
  TOOL_MISSING: "节点找不到所需的诊断工具。",
  TOOL_UNAVAILABLE: "节点无法启动诊断工具，请检查是否已安装及可执行。",
  TOOL_TIMEOUT: "节点诊断工具超时；没有重复下发。",
  TOOL_DENIED: "节点诊断工具权限不足。",
  TOOL_FAILED: "诊断工具退出异常。",
  DATA_TRUNCATED: "节点截断了诊断输出，未作为完整报告展示。",
  PROBE_FAILED: "探测超时、被拒绝或目标不可达。",
  TASK_FAILED: "节点未能完成这项任务。",
  TIMEOUT: "等待节点结果超时；已下发的任务不会被重复提交。"
};
var NodeGetError = class extends Error {
  code;
  constructor(code) {
    super(messages[code]);
    this.name = "NodeGetError";
    this.code = code;
  }
};
function fail(code) {
  throw new NodeGetError(code);
}
var record = (o) => !!o && typeof o === "object" && !Array.isArray(o);
var numeric = (n) => typeof n === "number" && Number.isFinite(n) && n >= 0;
var uuid = (s) => typeof s === "string" && /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(s);
function listConfig(raw) {
  if (raw === void 0 || raw === "") return null;
  if (typeof raw !== "string") return fail("CONFIG");
  let a;
  try {
    a = raw.trim().startsWith("[") ? JSON.parse(raw) : raw.split(",").map((s) => s.trim());
  } catch {
    return fail("CONFIG");
  }
  if (!Array.isArray(a) || !a.length || !a.every(uuid)) return fail("CONFIG");
  return new Set(a.map((s) => s.toLowerCase()));
}
var clock = { now: () => Date.now(), sleep: (ms2) => new Promise((r) => setTimeout(r, ms2)) };
function rpcFailure(obj, creatingExecute, blockingIp) {
  const code = obj.code ?? obj.error_id;
  const text = String(obj.message ?? obj.error_message ?? "").slice(0, 2e3);
  if (blockingIp && code === 102 && /Missing Task Create or Read \(ip\) permission for this Agent/i.test(text)) return fail("IP_DENIED");
  if (blockingIp && /\bTask \d+ timed out after \d+ms\b/i.test(text)) return fail("TIMEOUT");
  if (creatingExecute && code === 102 && /Missing Task Create \(execute\) permission for this Agent/i.test(text)) return fail("EXECUTE_DENIED");
  if (code === 102 || /permission denied|insufficient permissions/i.test(text)) return fail("RPC_DENIED");
  if (/task queue is full/i.test(text)) return fail("QUEUE_FULL");
  if (/not connected/i.test(text)) return fail("NODE_OFFLINE");
  return fail("RPC_ERROR");
}
function failure(k, error) {
  const msg = typeof error === "string" ? error.slice(0, 4096) : "";
  if (/task not allowed/i.test(msg)) return fail(k === "execute" ? "EXECUTE_DISABLED" : "NATIVE_DISABLED");
  if (k === "execute") {
    if (/allow_execute.*(?:disabled|false)/i.test(msg)) return fail("EXECUTE_DISABLED");
    if (/permission denied|operation not permitted|insufficient permissions/i.test(msg)) return fail("TOOL_DENIED");
    if (/\btimed out\b|\bdeadline exceeded\b|\boperation timeout\b/i.test(msg)) return fail("TOOL_TIMEOUT");
    if (/command execution failed/i.test(msg)) return fail("TOOL_UNAVAILABLE");
    if (/no such file or directory|executable file not found/i.test(msg)) return fail("TOOL_MISSING");
  }
  if ((k === "ping" || k === "tcp_ping") && !/task pool|pool.*timeout|task timed out|queue|resolving host|permission/i.test(msg) && /network is unreachable|host is unreachable|host unreachable|destination unreachable|no route to host|connection refused|tcp ping timeout|request timeout|request timed out|timeout\s*(?:\{|$)|timed out\s*$/i.test(msg))
    return fail("PROBE_FAILED");
  return fail("TASK_FAILED");
}
function unpack(k, raw) {
  if (!record(raw) || !Object.hasOwn(raw, k)) return fail("BAD_RESPONSE");
  const v = raw[k];
  if (k === "execute") {
    if (typeof v !== "string") return fail("BAD_RESPONSE");
    if (v.length > 256 * 1024 || /\[\.\.\. Output truncated, \d+ bytes omitted/i.test(v)) return fail("DATA_TRUNCATED");
    if (/\n\[Process exited with code -?\d+\]\s*$/.test(v)) {
      if (/permission denied|operation not permitted|insufficient permissions/i.test(v)) return fail("TOOL_DENIED");
      if (/\btimed out\b|\bdeadline exceeded\b|\boperation timeout\b/i.test(v)) return fail("TOOL_TIMEOUT");
      return fail("TOOL_FAILED");
    }
    return v;
  }
  if (k === "dns") {
    if (!Array.isArray(v) || v.length > 256) return fail("BAD_RESPONSE");
    return v.map((d) => {
      if (!record(d) || !["a", "aaaa"].includes(String(d.record_type)) || !numeric(d.time) || typeof d.data !== "string" || d.data.length > 253) return fail("BAD_RESPONSE");
      return { record_type: String(d.record_type), time: d.time, data: d.data };
    });
  }
  if (!numeric(v)) return fail("BAD_RESPONSE");
  return v;
}
var names = ["ping", "tcp_ping", "http_ping", "dns", "execute"];
var tools = ["curl", "nexttrace", "mtr", "traceroute", "dig"];
function checkInput(t) {
  if (!record(t) || Object.keys(t).length !== 1) return fail("TARGET_DENIED");
  const k = Object.keys(t)[0];
  if (!names.includes(k)) return fail("TARGET_DENIED");
  try {
    if ("ping" in t && !isPublicIP(t.ping)) return fail("TARGET_DENIED");
    if ("tcp_ping" in t && !isPublicIP(parseHostPort(t.tcp_ping).host)) return fail("TARGET_DENIED");
    if ("http_ping" in t) return fail("TARGET_DENIED");
    if ("dns" in t) {
      asDomain(t.dns.domain);
      if (!Array.isArray(t.dns.record_types) || !t.dns.record_types.length || t.dns.record_types.length > 2 || !t.dns.record_types.every((s) => s === "a" || s === "aaaa")) return fail("TARGET_DENIED");
      if (t.dns.dns_server != null && !RESOLVERS.some((ip) => t.dns.dns_server === ip + ":53")) return fail("TARGET_DENIED");
    }
    if ("execute" in t && (!tools.includes(t.execute.cmd) || !Array.isArray(t.execute.args) || t.execute.args.length > 64 || !t.execute.args.every((s) => typeof s === "string" && s.length <= 4096 && !/[\u0000-\u001f\u007f]/.test(s)))) return fail("TARGET_DENIED");
  } catch {
    return fail("TARGET_DENIED");
  }
  return k;
}
var NodeGet = class {
  env;
  rpc;
  time;
  ids;
  constructor(env, rpc, time = clock) {
    if (typeof env?.NODEGET_TOKEN !== "string" || !env.NODEGET_TOKEN.trim()) throw new NodeGetError("CONFIG");
    this.env = env;
    this.ids = listConfig(env.NODEGET_AGENT_UUIDS);
    this.time = time;
    this.rpc = rpc ?? ((m, p) => {
      const api = globalThis.nodeget;
      if (typeof api !== "function") return fail("CONFIG");
      return api(m, p);
    });
  }
  async call(method, params) {
    let obj;
    try {
      obj = await this.rpc(method, { ...params, token: this.env.NODEGET_TOKEN });
    } catch (e) {
      if (e instanceof NodeGetError) throw e;
      return fail("RPC_ERROR");
    }
    if (!record(obj)) return fail("BAD_RESPONSE");
    const creatingExecute = method === "task_create_task" && record(params.task_type) && Object.hasOwn(params.task_type, "execute");
    const blockingIp = method === "task_create_task_blocking" && params.task_type === "ip";
    if (record(obj.error)) return rpcFailure(obj.error, creatingExecute, blockingIp);
    if (!Object.hasOwn(obj, "result")) return fail("BAD_RESPONSE");
    if (record(obj.result) && typeof obj.result.error_id === "number") return rpcFailure(obj.result, creatingExecute, blockingIp);
    return obj.result;
  }
  async listNodes() {
    const all = this.ids ? [...this.ids] : await this.call("agent-uuid_list_all", {});
    if (!Array.isArray(all) || !all.every(uuid)) return fail("BAD_RESPONSE");
    const ids = [...new Set(all.map((s) => s.toLowerCase()))];
    const window = Number(this.env.ONLINE_WINDOW_MS ?? 9e4);
    if (!Number.isSafeInteger(window) || window < 1e3 || window > 36e5) return fail("CONFIG");
    const nodes = [];
    for (let i = 0; i < ids.length; i += 64) {
      const chunk = ids.slice(i, i + 64);
      const data = await this.call("agent_dynamic_data_multi_last_query", { uuids: chunk, fields: [] });
      if (!Array.isArray(data)) return fail("BAD_RESPONSE");
      const now = this.time.now(), recent = /* @__PURE__ */ new Map();
      for (const row of data) {
        if (!record(row) || !uuid(row.uuid) || !numeric(row.timestamp) || !chunk.includes(row.uuid.toLowerCase())) return fail("BAD_RESPONSE");
        if (row.timestamp >= now - window && row.timestamp <= now + 5e3) recent.set(row.uuid.toLowerCase(), row.timestamp);
      }
      if (!recent.size) continue;
      const keys = ["metadata_name", "metadata_hidden"];
      const meta = await this.call("kv_get_multi_value", { namespace_key: [...recent.keys()].flatMap((namespace) => keys.map((key) => ({ namespace, key }))) });
      if (!Array.isArray(meta)) return fail("BAD_RESPONSE");
      const label = /* @__PURE__ */ new Map(), hidden = /* @__PURE__ */ new Map();
      for (const row of meta) {
        if (!record(row) || !uuid(row.namespace) || !recent.has(row.namespace.toLowerCase()) || !keys.includes(String(row.key))) return fail("BAD_RESPONSE");
        const id = row.namespace.toLowerCase();
        if (row.key === "metadata_hidden") hidden.set(id, !(row.value === null || row.value === false || row.value === "false" || row.value === 0));
        else if (typeof row.value === "string") label.set(id, row.value.replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 120));
      }
      for (const [id, lastSeen] of recent) {
        if (!hidden.has(id)) return fail("BAD_RESPONSE");
        if (!hidden.get(id)) nodes.push({ id, lastSeen, name: label.get(id) || id });
      }
    }
    return nodes;
  }
  /**
   * Match 0.6.0 Dashboard's unit-enum "ip" task. The normal task_query type
   * filter is not reliable for the unit variant in SQLite; one bounded blocking
   * submission is the official native workflow. Never re-submit on timeout.
   */
  async lookupAgentIP(id) {
    if (!uuid(id) || this.ids && !this.ids.has(id.toLowerCase())) return fail("TARGET_DENIED");
    const r = await this.call("task_create_task_blocking", { target_uuid: id, task_type: "ip", timeout_ms: 8e3 });
    if (!record(r) || !uuid(r.agent_uuid) || r.agent_uuid.toLowerCase() !== id.toLowerCase() || typeof r.task_id !== "number" || !Number.isSafeInteger(r.task_id) || r.task_id < 1 || !numeric(r.timestamp) || typeof r.task_token !== "string" || !r.task_token || r.task_token.length > 4096 || typeof r.success !== "boolean") return fail("BAD_RESPONSE");
    if (r.success === false) return failure("ip", r.error_message);
    if (!record(r.task_event_result) || Object.keys(r.task_event_result).length !== 1) return fail("BAD_RESPONSE");
    const pair = r.task_event_result.ip;
    if (!Array.isArray(pair) || pair.length !== 2) return fail("BAD_RESPONSE");
    for (let i = 0; i < 2; i++) {
      const v = pair[i];
      if (v !== null && (typeof v !== "string" || v.includes(":") !== (i === 1) || !canonicalPeer(v))) return fail("BAD_RESPONSE");
    }
    return [pair[0], pair[1]];
  }
  async runTask(id, task, timeoutMs = 15e3) {
    if (!uuid(id) || this.ids && !this.ids.has(id.toLowerCase())) return fail("TARGET_DENIED");
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 12e4) return fail("CONFIG");
    const kind = checkInput(task);
    const stop = this.time.now() + timeoutMs;
    const created = await this.call("task_create_task", { target_uuid: id, task_type: task });
    if (!record(created) || typeof created.id !== "number" || !Number.isSafeInteger(created.id) || created.id < 1) return fail("BAD_RESPONSE");
    const condition = [{ uuid: id }, { task_id: created.id }, { type: kind }, { limit: 1 }];
    let delay = 150;
    while (this.time.now() < stop) {
      const rows = await this.call("task_query", { task_data_query: { condition } });
      if (!Array.isArray(rows) || rows.length > 1) return fail("BAD_RESPONSE");
      if (rows.length) {
        const r = rows[0];
        if (!record(r) || r.task_id !== created.id || r.uuid !== id || !record(r.task_event_type) || !Object.hasOwn(r.task_event_type, kind)) return fail("BAD_RESPONSE");
        if (r.success === true) return unpack(kind, r.task_event_result);
        if (r.success === false) return failure(kind, r.error_message);
        if (r.success !== null) return fail("BAD_RESPONSE");
      }
      const left = stop - this.time.now();
      if (left <= 0) break;
      await this.time.sleep(Math.min(left, delay));
      delay = Math.min(900, delay * 2);
    }
    return fail("TIMEOUT");
  }
};

// node_modules/@noble/hashes/esm/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
}
function anumber(n) {
  if (!Number.isSafeInteger(n) || n < 0)
    throw new Error("positive integer expected, got " + n);
}
function abytes(b, ...lengths) {
  if (!isBytes(b))
    throw new Error("Uint8Array expected");
  if (lengths.length > 0 && !lengths.includes(b.length))
    throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new Error("Hash should be wrapped by utils.createHasher");
  anumber(h.outputLen);
  anumber(h.blockLen);
}
function aexists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("Hash instance has been destroyed");
  if (checkFinished && instance.finished)
    throw new Error("Hash#digest() has already been called");
}
function aoutput(out, instance) {
  abytes(out);
  const min = instance.outputLen;
  if (out.length < min) {
    throw new Error("digestInto() expects output buffer of length at least " + min);
  }
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
function rotr(word, shift) {
  return word << 32 - shift | word >>> shift;
}
function utf8ToBytes(str) {
  if (typeof str !== "string")
    throw new Error("string expected");
  return new Uint8Array(new TextEncoder().encode(str));
}
function toBytes(data) {
  if (typeof data === "string")
    data = utf8ToBytes(data);
  abytes(data);
  return data;
}
var Hash = class {
};
function createHasher(hashCons) {
  const hashC = (msg) => hashCons().update(toBytes(msg)).digest();
  const tmp = hashCons();
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.create = () => hashCons();
  return hashC;
}

// node_modules/@noble/hashes/esm/hmac.js
var HMAC = class extends Hash {
  constructor(hash, _key) {
    super();
    this.finished = false;
    this.destroyed = false;
    ahash(hash);
    const key = toBytes(_key);
    this.iHash = hash.create();
    if (typeof this.iHash.update !== "function")
      throw new Error("Expected instance of class which extends utils.Hash");
    this.blockLen = this.iHash.blockLen;
    this.outputLen = this.iHash.outputLen;
    const blockLen = this.blockLen;
    const pad = new Uint8Array(blockLen);
    pad.set(key.length > blockLen ? hash.create().update(key).digest() : key);
    for (let i = 0; i < pad.length; i++)
      pad[i] ^= 54;
    this.iHash.update(pad);
    this.oHash = hash.create();
    for (let i = 0; i < pad.length; i++)
      pad[i] ^= 54 ^ 92;
    this.oHash.update(pad);
    clean(pad);
  }
  update(buf) {
    aexists(this);
    this.iHash.update(buf);
    return this;
  }
  digestInto(out) {
    aexists(this);
    abytes(out, this.outputLen);
    this.finished = true;
    this.iHash.digestInto(out);
    this.oHash.update(out);
    this.oHash.digestInto(out);
    this.destroy();
  }
  digest() {
    const out = new Uint8Array(this.oHash.outputLen);
    this.digestInto(out);
    return out;
  }
  _cloneInto(to) {
    to || (to = Object.create(Object.getPrototypeOf(this), {}));
    const { oHash, iHash, finished, destroyed, blockLen, outputLen } = this;
    to = to;
    to.finished = finished;
    to.destroyed = destroyed;
    to.blockLen = blockLen;
    to.outputLen = outputLen;
    to.oHash = oHash._cloneInto(to.oHash);
    to.iHash = iHash._cloneInto(to.iHash);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
  destroy() {
    this.destroyed = true;
    this.oHash.destroy();
    this.iHash.destroy();
  }
};
var hmac = (hash, key, message) => new HMAC(hash, key).update(message).digest();
hmac.create = (hash, key) => new HMAC(hash, key);

// node_modules/@noble/hashes/esm/_md.js
function setBigUint64(view, byteOffset, value, isLE) {
  if (typeof view.setBigUint64 === "function")
    return view.setBigUint64(byteOffset, value, isLE);
  const _32n = BigInt(32);
  const _u32_max = BigInt(4294967295);
  const wh = Number(value >> _32n & _u32_max);
  const wl = Number(value & _u32_max);
  const h = isLE ? 4 : 0;
  const l = isLE ? 0 : 4;
  view.setUint32(byteOffset + h, wh, isLE);
  view.setUint32(byteOffset + l, wl, isLE);
}
function Chi(a, b, c) {
  return a & b ^ ~a & c;
}
function Maj(a, b, c) {
  return a & b ^ a & c ^ b & c;
}
var HashMD = class extends Hash {
  constructor(blockLen, outputLen, padOffset, isLE) {
    super();
    this.finished = false;
    this.length = 0;
    this.pos = 0;
    this.destroyed = false;
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    data = toBytes(data);
    abytes(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        continue;
      }
      buffer.set(data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
      }
    }
    this.length += data.length;
    this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    clean(this.buffer.subarray(pos));
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      pos = 0;
    }
    for (let i = pos; i < blockLen; i++)
      buffer[i] = 0;
    setBigUint64(view, blockLen - 8, BigInt(this.length * 8), isLE);
    this.process(view, 0);
    const oview = createView(out);
    const len = this.outputLen;
    if (len % 4)
      throw new Error("_sha2: outputLen should be aligned to 32bit");
    const outLen = len / 4;
    const state = this.get();
    if (outLen > state.length)
      throw new Error("_sha2: outputLen bigger than state");
    for (let i = 0; i < outLen; i++)
      oview.setUint32(4 * i, state[i], isLE);
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneInto(to) {
    to || (to = new this.constructor());
    to.set(...this.get());
    const { blockLen, buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (length % blockLen)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
var SHA256_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  3144134277,
  1013904242,
  2773480762,
  1359893119,
  2600822924,
  528734635,
  1541459225
]);

// node_modules/@noble/hashes/esm/sha2.js
var SHA256_K = /* @__PURE__ */ Uint32Array.from([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var SHA256_W = /* @__PURE__ */ new Uint32Array(64);
var SHA256 = class extends HashMD {
  constructor(outputLen = 32) {
    super(64, outputLen, 8, false);
    this.A = SHA256_IV[0] | 0;
    this.B = SHA256_IV[1] | 0;
    this.C = SHA256_IV[2] | 0;
    this.D = SHA256_IV[3] | 0;
    this.E = SHA256_IV[4] | 0;
    this.F = SHA256_IV[5] | 0;
    this.G = SHA256_IV[6] | 0;
    this.H = SHA256_IV[7] | 0;
  }
  get() {
    const { A, B, C, D, E, F, G, H } = this;
    return [A, B, C, D, E, F, G, H];
  }
  // prettier-ignore
  set(A, B, C, D, E, F, G, H) {
    this.A = A | 0;
    this.B = B | 0;
    this.C = C | 0;
    this.D = D | 0;
    this.E = E | 0;
    this.F = F | 0;
    this.G = G | 0;
    this.H = H | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getUint32(offset, false);
    for (let i = 16; i < 64; i++) {
      const W15 = SHA256_W[i - 15];
      const W2 = SHA256_W[i - 2];
      const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
      const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
      SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
    }
    let { A, B, C, D, E, F, G, H } = this;
    for (let i = 0; i < 64; i++) {
      const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
      const T1 = H + sigma1 + Chi(E, F, G) + SHA256_K[i] + SHA256_W[i] | 0;
      const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
      const T2 = sigma0 + Maj(A, B, C) | 0;
      H = G;
      G = F;
      F = E;
      E = D + T1 | 0;
      D = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
    }
    A = A + this.A | 0;
    B = B + this.B | 0;
    C = C + this.C | 0;
    D = D + this.D | 0;
    E = E + this.E | 0;
    F = F + this.F | 0;
    G = G + this.G | 0;
    H = H + this.H | 0;
    this.set(A, B, C, D, E, F, G, H);
  }
  roundClean() {
    clean(SHA256_W);
  }
  destroy() {
    this.set(0, 0, 0, 0, 0, 0, 0, 0);
    clean(this.buffer);
  }
};
var sha256 = /* @__PURE__ */ createHasher(() => new SHA256());

// node_modules/@noble/hashes/esm/sha256.js
var sha2562 = sha256;

// src/security.ts
var SecurityError = class extends Error {
  status;
  constructor(status, message) {
    super(message);
    this.status = status;
  }
};
function passcode(env) {
  const x = env.ACCESS_PASSCODE;
  if (x === void 0 || x === "") return void 0;
  if (typeof x !== "string" || x.length > 256 || !/^[\x21-\x7e]+$/.test(x)) throw new SecurityError(503, "访问口令配置无效。");
  return x;
}
function equalCode(a, b) {
  if (a.length > 256) return false;
  let diff = a.length ^ b.length;
  for (let i = 0; i < b.length; i++) diff |= (a.charCodeAt(i) || 0) ^ b.charCodeAt(i);
  return diff === 0;
}
var deny = () => new SecurityError(401, "请先输入访问口令。");
function clientKey(request) {
  return canonicalPeer(request.headers.get("NG-Connecting-IP") ?? "") ?? "shared";
}
var NATIVE_TOKEN = /^[A-Za-z0-9]{16}:[A-Za-z0-9]{32}$/;
var HEX256 = /^[0-9a-f]{64}$/i;
var LONG_TTL = 864e5;
var SHORT_TTL = 288e5;
function sessionPolicy(env) {
  const ttl = env.SESSION_TTL_DAYS === void 0 ? "7" : env.SESSION_TTL_DAYS;
  if (typeof ttl !== "string" || !/^(?:[1-9]|[12][0-9]|30)$/.test(ttl) || String(Number(ttl)) !== ttl) throw new SecurityError(503, "SESSION_TTL_DAYS 必须为 1–30 天的整数。");
  const explicit = env.SESSION_SECRET;
  if (explicit !== void 0 && (typeof explicit !== "string" || explicit.length !== 64 || !HEX256.test(explicit))) throw new SecurityError(503, "SESSION_SECRET 必须为随机 32 字节的 64 位十六进制字符串。");
  return { ttl: Number(ttl) * LONG_TTL, explicit };
}
function sessionKey(env, secret, ctx) {
  const { ttl, explicit } = sessionPolicy(env);
  const apiToken = env.NODEGET_TOKEN;
  if (typeof apiToken !== "string" || !apiToken || apiToken.length > 4096) throw new SecurityError(503, "Worker 的 NODEGET_TOKEN 配置无效。");
  if (explicit === void 0 && (apiToken.length !== 49 || !NATIVE_TOKEN.test(apiToken))) return null;
  const name = ctx && typeof ctx === "object" ? ctx.workerName : null;
  if (typeof name !== "string" || !name.trim() || name.length > 256 || /[\x00-\x1f\x7f]/.test(name)) throw new SecurityError(503, "无法建立此 Worker 的登录会话。");
  const key = hmac(sha2562, explicit === void 0 ? apiToken : explicit.toLowerCase(), JSON.stringify([
    "nodeget-looking-glass/session-key/v1",
    name,
    explicit === void 0 ? null : apiToken,
    secret,
    ttl
  ]));
  return { key, ttl };
}
function signature(key, payload) {
  return Array.from(hmac(sha2562, key, "nodeget-looking-glass/auth/v1:" + payload), (n) => n.toString(16).padStart(2, "0")).join("");
}
function issueSession(request, env, ctx, remember, now = Date.now()) {
  const secret = passcode(env);
  if (!secret) throw new SecurityError(409, "公开模式无需登录。");
  const header = request.headers.get("x-lg-passcode");
  if (header === null || !equalCode(header, secret)) throw deny();
  const signing = sessionKey(env, secret, ctx);
  if (!signing) return { sessionToken: null, expiresAt: null };
  const expiresAt = now + (remember ? signing.ttl : SHORT_TTL);
  const payload = "v1." + now + "." + expiresAt;
  return { sessionToken: payload + "." + signature(signing.key, payload), expiresAt };
}
function verifySession(token, env, secret, ctx, now) {
  if (token.length > 113) return false;
  const match = /^v1\.([1-9][0-9]{0,15})\.([1-9][0-9]{0,15})\.([0-9a-f]{64})$/.exec(token);
  if (!match) return false;
  const signing = sessionKey(env, secret, ctx);
  if (!signing) return false;
  const issued = Number(match[1]), expires = Number(match[2]), duration = expires - issued;
  if (!Number.isSafeInteger(issued) || !Number.isSafeInteger(expires) || issued > now || expires <= now || duration !== SHORT_TTL && duration !== signing.ttl) return false;
  return equalCode(match[3], signature(signing.key, "v1." + match[1] + "." + match[2]));
}
function assertAccess(request, env, ctx, now = Date.now()) {
  const secret = passcode(env);
  if (!secret) return;
  const header = request.headers.get("x-lg-passcode");
  if (header !== null) {
    if (!equalCode(header, secret)) throw deny();
    return;
  }
  const token = request.headers.get("x-lg-session");
  if (token === null || !verifySession(token, env, secret, ctx, now)) throw deny();
}
var DEFAULTS = { perMinute: 12, maxConcurrent: 4, leaseMs: 9e4, maxPeers: 2048 };
function within(n, f, cap) {
  if (n === void 0) return f;
  if (!Number.isSafeInteger(n) || n < 1 || n > cap) throw new Error("限流配置不在允许范围内。");
  return n;
}
var Limits = class {
  perMinute;
  maxConcurrent;
  maxPeers;
  leaseMs;
  visitors = /* @__PURE__ */ new Map();
  leases = /* @__PURE__ */ new Map();
  constructor(opts = {}) {
    this.perMinute = within(opts.perMinute, DEFAULTS.perMinute, 120);
    this.maxConcurrent = within(opts.maxConcurrent, DEFAULTS.maxConcurrent, 32);
    this.maxPeers = within(opts.maxPeers, DEFAULTS.maxPeers, 16384);
    this.leaseMs = within(opts.leaseMs, DEFAULTS.leaseMs, 6e5);
  }
  charge(peer, now = Date.now(), weight = 1) {
    if (!Number.isSafeInteger(weight) || weight < 1 || weight > this.perMinute) throw new SecurityError(429, "本次诊断超过频率配额，请稍后再试。");
    const key = canonicalPeer(peer) ?? "shared", threshold = now - 6e4;
    const history = (this.visitors.get(key) ?? []).filter((t) => t > threshold);
    if (history.length + weight > this.perMinute) throw new SecurityError(429, "本分钟请求次数已用完，请稍后再试。");
    if (!this.visitors.has(key) && this.visitors.size >= this.maxPeers) {
      for (const [k, h] of this.visitors) if (h[h.length - 1] <= threshold) this.visitors.delete(k);
      if (this.visitors.size >= this.maxPeers) throw new SecurityError(429, "访客较多，请稍后再试。");
    }
    for (let i = 0; i < weight; i++) history.push(now);
    this.visitors.set(key, history);
  }
  acquire(now = Date.now()) {
    for (const [k, t] of this.leases) if (t <= now) this.leases.delete(k);
    if (this.leases.size >= this.maxConcurrent) throw new SecurityError(429, "探测任务已满，请稍后再试。");
    const key = {};
    this.leases.set(key, now + this.leaseMs);
    return () => {
      this.leases.delete(key);
    };
  }
};

// src/parsers/asn.ts
var known = {
  AS4809: { label: "中国电信 CN2", category: "telecom" },
  AS4134: { label: "中国电信 163", category: "telecom" },
  AS9929: { label: "中国联通 CUII", category: "unicom" },
  AS4837: { label: "中国联通 169", category: "unicom" },
  AS58807: { label: "中国移动国际 CMI", category: "mobile" },
  AS58453: { label: "中国移动国际 CMI", category: "mobile" },
  AS9808: { label: "中国移动 CMNET", category: "mobile" },
  AS9002: { label: "RETN", category: "transit" }
};
function normalizeAsn(input) {
  if (typeof input !== "string" && typeof input !== "number") return null;
  const match = /^(?:AS)?([0-9]{1,10})$/i.exec(String(input).trim());
  if (!match) return null;
  const n = Number(match[1]);
  return n > 0 && n < 4294967295 ? "AS" + n : null;
}
function asnBadge(input) {
  const asn = normalizeAsn(input);
  return asn ? known[asn] ?? null : null;
}

// src/parsers/common.ts
function record2(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value : {};
}
function invalid2(format) {
  throw new Error("无法识别 " + format + " 输出");
}
function bounded(raw, format) {
  if (typeof raw !== "string" || !raw.trim() || raw.length > 256 * 1024) invalid2(format);
  return raw.trim();
}
function json(raw, format, preamble = false) {
  const text = bounded(raw, format);
  try {
    return record2(JSON.parse(text));
  } catch {
  }
  if (preamble) {
    const last = text.slice(text.lastIndexOf("\n") + 1);
    try {
      return record2(JSON.parse(last));
    } catch {
    }
  }
  return invalid2(format);
}
function ms(n) {
  return typeof n === "number" && Number.isFinite(n) && n >= 0 ? n : null;
}
function shortText(s) {
  return typeof s === "string" && s.trim() ? s.trim().slice(0, 160) : null;
}
function ipOf(s) {
  return typeof s === "string" && s.length <= 45 ? canonicalPeer(s) : null;
}
function round(n) {
  return Math.round(n * 1e3) / 1e3;
}

// src/parsers/latency.ts
function summarizePing(samples) {
  if (samples.length > 128 || samples.some((x) => x !== null && ms(x) === null)) invalid2("ping");
  const ok = samples.filter((n) => n !== null);
  const sum = ok.reduce((a, b) => a + b, 0);
  const delta = ok.slice(1).reduce((a, b, i) => a + Math.abs(b - ok[i]), 0);
  return {
    samples: [...samples],
    sent: samples.length,
    received: ok.length,
    lossPct: samples.length ? round(100 * (samples.length - ok.length) / samples.length) : null,
    minMs: ok.length ? Math.min(...ok) : null,
    avgMs: ok.length ? round(sum / ok.length) : null,
    maxMs: ok.length ? Math.max(...ok) : null,
    jitterMs: ok.length > 1 ? round(delta / (ok.length - 1)) : null
  };
}
function nativeMs(result, key) {
  return ms(record2(result)[key]) ?? invalid2(key);
}
function parseNativePing(result) {
  return nativeMs(result, "ping");
}
function parseNativeTcp(result) {
  return { connected: true, latencyMs: nativeMs(result, "tcp_ping") };
}
function parseCurl(raw) {
  const v = json(raw, "curl");
  function seconds(k) {
    const u = v[k], n = typeof u === "string" && /^\d+(?:\.\d+)?$/.test(u) ? Number(u) : u;
    return ms(n) ?? invalid2("curl " + k);
  }
  const dns = seconds("time_namelookup"), connect = seconds("time_connect"), tls = seconds("time_appconnect"), ttfb = seconds("time_starttransfer"), total = seconds("time_total"), ready = tls || connect;
  const code = Number(v.http_code ?? v.response_code);
  if (!Number.isInteger(code) || code < 100 || code > 599 || connect < dns || tls !== 0 && tls < connect || ttfb < ready || total < ttfb)
    invalid2("curl 请求或时间线");
  const milli = (n) => round(n * 1e3);
  return {
    status: code,
    version: shortText(String(v.http_version ?? "")),
    ip: ipOf(v.remote_ip),
    dnsMs: milli(dns),
    tcpMs: milli(connect - dns),
    tlsMs: tls ? milli(tls - connect) : null,
    ttfbMs: milli(ttfb),
    totalMs: milli(total),
    waitMs: milli(ttfb - ready),
    transferMs: milli(total - ttfb)
  };
}

// src/parsers/trace.ts
function ttlOf(v) {
  return typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 255 ? v : null;
}
function make(ttl, ip) {
  return { ttl, ip, asn: null, operator: null, location: null, rtts: [], avgMs: null, asnSource: null, badge: null };
}
function average(v) {
  return v.length ? round(v.reduce((a, b) => a + b, 0) / v.length) : null;
}
function geo(hop, raw) {
  const g = record2(raw), asn = normalizeAsn(g.asnumber);
  if (!hop.asn && asn) {
    hop.asn = asn;
    hop.asnSource = "nexttrace";
    hop.badge = asnBadge(asn);
  }
  hop.operator = hop.operator ?? shortText(g.isp) ?? shortText(g.owner) ?? hop.badge?.label ?? null;
  const labels = [
    shortText(g.country) ?? shortText(g.country_en),
    shortText(g.prov) ?? shortText(g.prov_en),
    shortText(g.city) ?? shortText(g.city_en),
    shortText(g.district)
  ].filter((x) => x !== null);
  if (!hop.location && labels.length) hop.location = [...new Set(labels)].join(" · ");
}
function parseNexttrace(raw) {
  const groups = json(raw, "NextTrace", true).Hops;
  if (!Array.isArray(groups) || !groups.length || groups.length > 255) invalid2("NextTrace Hops");
  const hops = /* @__PURE__ */ new Map();
  function get(ttl, ip) {
    const key = ttl + "/" + ip;
    if (!hops.has(key)) hops.set(key, make(ttl, ip));
    return hops.get(key);
  }
  let count = 0;
  for (let n = 0; n < groups.length; n++) {
    const attempts = groups[n];
    if (attempts === null || Array.isArray(attempts) && !attempts.length) {
      get(n + 1, null);
      continue;
    }
    if (!Array.isArray(attempts) || attempts.length > 128) invalid2("NextTrace Hop");
    for (const attempt of attempts) {
      const o = record2(attempt);
      count++;
      if (typeof o.Success !== "boolean") invalid2("NextTrace Success");
      const ttl = ttlOf(o.TTL) ?? n + 1;
      const ip = o.Success ? ipOf(record2(o.Address).IP) ?? ipOf(o.Address) : null;
      const ns = ms(o.RTT);
      if (o.Success && (!ip || ns === null)) invalid2("NextTrace address/RTT");
      const h = get(ttl, ip);
      if (!ip) continue;
      h.rtts.push(round(ns / 1e6));
      geo(h, o.Geo);
    }
  }
  if (!count) invalid2("NextTrace attempts");
  const result = [...hops.values()];
  for (const h of result) h.avgMs = average(h.rtts);
  return result;
}
function hostIP(host) {
  const h = shortText(host);
  if (!h) return null;
  return ipOf(h) ?? ipOf(/\(([^()\s]+)\)\s*$/.exec(h)?.[1]);
}
function parseMtr(raw) {
  const hubs = record2(json(raw, "mtr", true).report).hubs;
  if (!Array.isArray(hubs) || !hubs.length || hubs.length > 255) invalid2("mtr report.hubs");
  return hubs.map((item) => {
    const o = record2(item), ttl = ttlOf(o.count);
    if (!ttl || typeof o.host !== "string") return invalid2("mtr hop");
    const ip = hostIP(o.host), h = make(ttl, ip);
    const asn = ip ? normalizeAsn(o.ASN) : null;
    if (asn) {
      h.asn = asn;
      h.asnSource = "mtr";
      h.badge = asnBadge(asn);
      h.operator = h.badge?.label ?? null;
    }
    if (ip && ms(o["Loss%"]) !== 100) h.avgMs = ms(o.Avg);
    return h;
  });
}
function parseTraceroute(raw) {
  const result = [];
  for (const line of bounded(raw, "traceroute").split(/\r?\n/)) {
    const match = /^\s*(\d{1,3})\s+(.+)$/.exec(line);
    if (!match) continue;
    const ttl = ttlOf(Number(match[1]));
    if (!ttl) continue;
    const samples = /* @__PURE__ */ new Map();
    const row = (ip) => {
      if (!samples.has(ip)) samples.set(ip, make(ttl, ip));
      return samples.get(ip);
    };
    let current = null;
    const tokens = match[2].trim().split(/\s+/);
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i], ip = ipOf(tok.replace(/^\(|\)$/g, ""));
      if (ip) {
        current = ip;
        row(ip);
        continue;
      }
      if (tok === "*") {
        row(null);
        continue;
      }
      if (current && /^\d+(?:\.\d+)?(?:ms)?$/.test(tok) && (tok.endsWith("ms") || /^ms(?:$|!)/.test(tokens[i + 1] ?? ""))) {
        const rtt = ms(Number(tok.replace(/ms$/, "")));
        if (rtt !== null) row(current).rtts.push(rtt);
      }
    }
    for (const h of samples.values()) {
      h.avgMs = average(h.rtts);
      result.push(h);
    }
    if (result.length > 4096) invalid2("traceroute 长度");
  }
  return result.length ? result : invalid2("traceroute 跳点");
}

// src/parsers/dns.ts
var allowedTypes = /* @__PURE__ */ new Set(["A", "AAAA", "CNAME", "MX", "NS", "TXT", "PTR", "SRV", "SOA", "CAA"]);
function cleanValue(type, value) {
  if (type === "A" || type === "AAAA") {
    const ip = ipOf(value);
    if (!ip || (type === "A" ? value.includes(":") : !value.includes(":"))) return null;
    return ip;
  }
  if (value.length > 1024 || !value.trim()) return null;
  return /^(CNAME|NS|PTR)$/.test(type) ? value.toLowerCase().replace(/\.$/, "") : value;
}
function parseDig(raw, resolver = "default") {
  const text = bounded(raw, "dig");
  const statuses = [], answers = [];
  let section = "";
  for (const line of text.split(/\r?\n/)) {
    const header = /^;;[^\n]*->>HEADER<<-[^\n]*\bstatus:\s*([A-Z0-9_]+)/i.exec(line);
    if (header) {
      statuses.push(header[1].toUpperCase());
      section = "";
      continue;
    }
    const sectionLine = /^;;\s*(\w+) SECTION:/i.exec(line);
    if (sectionLine) {
      section = sectionLine[1].toUpperCase();
      continue;
    }
    if (line.startsWith(";") || section && section !== "ANSWER") continue;
    const rr = /^(\S+)\s+(\d{1,10})\s+IN\s+(\S+)\s+(.+)$/i.exec(line.trim());
    if (!rr || !allowedTypes.has(rr[3].toUpperCase()) || Number(rr[2]) > 4294967295) continue;
    const type = rr[3].toUpperCase(), value = cleanValue(type, rr[4].trim());
    if (value !== null) answers.push({ name: rr[1].slice(0, 254), ttl: Number(rr[2]), type, value });
    if (answers.length > 1024) invalid2("dig 答案长度");
  }
  if (!answers.length && !statuses.length) invalid2("dig 应答");
  const unique = [...new Set(statuses)];
  return { resolver, answers, status: unique.length ? unique.join("/") : "NOERROR" };
}
function parseNativeDns(payload, resolver = "default", name = "") {
  const rows = record2(payload).dns;
  if (!Array.isArray(rows) || !rows.length || rows.length > 1024) return invalid2("NodeGet dns");
  const answers = rows.map((entry) => {
    const r = record2(entry), type = typeof r.record_type === "string" ? r.record_type.toUpperCase() : "";
    if (!allowedTypes.has(type) || typeof r.data !== "string") return invalid2("NodeGet dns 记录");
    const value = cleanValue(type, r.data), timeMs = ms(r.time);
    if (value === null || timeMs === null) return invalid2("NodeGet dns 数据");
    return { name, type, value, ttl: null, timeMs };
  });
  return { resolver, answers, status: "NOERROR" };
}
function compareDns(sources) {
  if (sources.length > 32) invalid2("DNS 来源数");
  const valid = sources.filter((s) => s.status === "NOERROR" || s.status === "NXDOMAIN");
  const unique = new Set(valid.map((s) => s.status + "|" + [...new Set(s.answers.filter((x) => x.type === "A" || x.type === "AAAA").map((x) => x.type + " " + x.value))].sort().join(",")));
  const partial = valid.length !== sources.length;
  const consistent = unique.size > 1 ? false : valid.length < 2 || partial ? null : true;
  const note = consistent === false ? "解析结果有差异；CDN、地域调度和缓存都可能产生差异，单凭此结果不能判定污染。" : consistent === true ? "各来源返回的地址集合一致（忽略 TTL 和顺序）。" : "可比较的成功响应不足或有来源失败，不能确认一致性。";
  return { sources: [...sources], consistent, note };
}

// src/diagnostics.ts
var quick = [
  { label: "Cloudflare", target: "1.1.1.1" },
  { label: "OpenAI", target: "chatgpt.com" },
  { label: "Netflix", target: "www.netflix.com" },
  { label: "安徽联通", target: "58.242.2.2" },
  { label: "深圳联通", target: "210.21.196.6" },
  { label: "深圳移动", target: "120.196.165.24" }
];
var carriers = [
  { label: "深圳电信", target: "202.96.134.133" },
  { label: "深圳联通", target: "210.21.196.6" },
  { label: "深圳移动", target: "120.196.165.24" },
  { label: "上海电信", target: "202.96.209.133" },
  { label: "上海联通", target: "210.22.70.3" },
  { label: "上海移动", target: "211.136.150.66" },
  { label: "北京电信", target: "219.141.136.10" },
  { label: "北京联通", target: "202.106.0.20" },
  { label: "北京移动", target: "221.179.155.161" }
];
function presets(raw, fallback, max) {
  if (raw === void 0 || raw === "") return fallback;
  try {
    const rows = typeof raw === "string" && raw.length <= 16384 ? JSON.parse(raw) : null;
    if (!Array.isArray(rows) || !rows.length || rows.length > max) throw 0;
    return rows.map((p) => {
      if (!p || typeof p.label !== "string" || !p.label.trim() || p.label.length > 64 || /[\x00-\x1f\x7f]/.test(p.label)) throw 0;
      return { label: p.label, target: normalizeHost(p.target) };
    });
  } catch {
    throw new SecurityError(503, "目标预设格式错误；请检查 Worker 环境配置。");
  }
}
function config(env) {
  const ports = (env.PUBLIC_TCP_PORTS ?? "80,443").split(",").map((p) => p.trim());
  if (ports.length > 16 || ports.some((s) => !/^\d{1,5}$/.test(s) || +s < 1 || +s > 65535)) throw new SecurityError(503, "公开端口配置错误。");
  return { quickTargets: presets(env.QUICK_TARGETS, quick, 24), carriers: presets(env.CARRIER_TARGETS, carriers, 9), ports: ports.map(Number), publicMode: !env.ACCESS_PASSCODE };
}
function publicError(e) {
  if (e instanceof SecurityError || e instanceof TargetError) return { status: e.status, error: e.message };
  if (e instanceof NodeGetError) {
    const map = {
      NATIVE_DISABLED: [403, "节点未允许此类原生诊断任务。"],
      PROBE_FAILED: [422, "目标未响应或拒绝连接。"],
      EXECUTE_DISABLED: [403, "节点未允许执行工具；请检查 allow_task_type 或 allow_execute。"],
      EXECUTE_DENIED: [403, "Token 未授权创建 execute 任务。"],
      TOOL_DENIED: [403, "节点诊断工具权限不足。"],
      TOOL_TIMEOUT: [504, "节点诊断工具超时；没有重复下发。"],
      TOOL_MISSING: [422, "节点未安装所需工具。"],
      CONFIG: [503, "Worker 配置不完整，请检查 Token 及环境变量。"],
      TARGET_DENIED: [403, "节点或目标未获允许。"],
      TOOL_UNAVAILABLE: [422, "节点未安装所需工具，或此工具无法启动。"],
      TOOL_FAILED: [422, "诊断工具未正常完成。"],
      TIMEOUT: [504, "等待节点返回结果超时；没有重复下发。"],
      NODE_OFFLINE: [409, "节点不在线或没有订阅任务。"],
      QUEUE_FULL: [429, "节点队列已满，请稍后再试。"],
      RPC_DENIED: [503, "NodeGet 拒绝此操作，请管理员检查 Token 的权限。"],
      IP_DENIED: [503, "Token 未授权目标探针的 Task Create/Read (ip)；请检查权限或配置 PEER_TARGETS。"],
      BAD_RESPONSE: [502, "NodeGet 返回了无法识别的数据。"],
      DATA_TRUNCATED: [502, "节点输出被截断。"]
    };
    const [status, error] = map[e.code] ?? [502, "NodeGet 未完成此任务，请检查节点及服务端记录。"];
    return { status, error };
  }
  return { status: 502, error: "无法读取诊断结果，请检查节点工具的版本和返回格式。" };
}
var hasCode = (e, ...keys) => e instanceof NodeGetError && keys.includes(e.code);
var formatIP = (ip) => ip.includes(":") ? "[" + ip + "]" : ip;
var mods = ["ping", "trace", "http", "tcp", "dns", "carriers"];
function parseInput(b) {
  if (!b || typeof b !== "object" || Array.isArray(b)) throw new TargetError("请求必须是 JSON 对象。");
  const q = b;
  if (Object.keys(q).some((k) => !["mode", "node", "target"].includes(k)) || typeof q.node !== "string" || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(q.node) || !mods.includes(q.mode)) throw new TargetError("节点或诊断类型无效。");
  if (q.mode === "carriers" && (q.target === void 0 || q.target === "")) return { mode: "carriers", node: q.node, target: "" };
  if (typeof q.target !== "string" || !q.target || q.target.length > 2048 || q.mode === "carriers") throw new TargetError("请输入单个合法目标；三网连测只使用预设。");
  return { mode: q.mode, node: q.node, target: q.target };
}
async function mapLimit(items, n, work) {
  const out = new Array(items.length);
  let ix = 0, stopped = false;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (!stopped) {
      const i = ix++;
      if (i >= items.length) break;
      try {
        out[i] = await work(items[i]);
      } catch (e) {
        stopped = true;
        throw e;
      }
    }
  }));
  return out;
}
async function ripe(endpoint, resource) {
  let timer;
  const controller = typeof AbortController === "function" ? new AbortController() : void 0;
  try {
    return await Promise.race([(async () => {
      const r = await fetch(
        "https://stat.ripe.net/data/" + endpoint + "/data.json?resource=" + encodeURIComponent(resource),
        { redirect: "error", ...controller ? { signal: controller.signal } : {} }
      );
      if (!r.ok || r.redirected) return null;
      const text = await r.text();
      if (text.length > 16384) return null;
      return JSON.parse(text)?.data ?? null;
    })(), new Promise((r) => {
      timer = setTimeout(() => {
        controller?.abort();
        r(null);
      }, 1500);
    })]);
  } catch {
    return null;
  } finally {
    if (timer !== void 0) clearTimeout(timer);
  }
}
async function enrich(hops, enabled) {
  if (!enabled) return;
  const ips = [...new Set(hops.filter((h) => !h.asn && h.ip && isPublicIP(h.ip)).map((h) => h.ip))].slice(0, 12);
  await mapLimit(ips, 3, async (ip) => {
    const data = await ripe("network-info", ip);
    if (!Array.isArray(data?.asns) || data.asns.length !== 1) return;
    const asn = normalizeAsn(data.asns[0]);
    if (!asn) return;
    for (const h of hops.filter((h2) => h2.ip === ip && !h2.asn)) {
      h.asn = asn;
      h.asnSource = "enrichment";
      h.badge = asnBadge(asn);
      h.operator ??= h.badge?.label ?? null;
    }
  });
  const holders = [...new Set(hops.filter((h) => h.ip && isPublicIP(h.ip) && !h.operator && h.asn).map((h) => h.asn))].slice(0, 6);
  await mapLimit(holders, 3, async (asn) => {
    const data = await ripe("as-overview", asn);
    const holder = typeof data?.holder === "string" ? data.holder.replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 120) : "";
    if (holder) {
      for (const h of hops) if (!h.operator && h.asn === asn) h.operator = holder;
    }
  });
}
var taskRate = new Limits({ perMinute: 90 });
function acquireTaskSlot(limits2) {
  const release = limits2.acquire();
  try {
    taskRate.charge("shared");
  } catch {
    release();
    throw new SecurityError(429, "探针任务达到全局每分钟配额，请稍后再试。");
  }
  return release;
}
async function diagnose(raw, env, client, limits2, lookup) {
  const input = parseInput(raw), { node, mode, target } = input, options = config(env);
  const allow = new Set([...options.quickTargets, ...options.carriers].map((p) => p.target));
  function gate(host2, port) {
    if (options.publicMode && (!allow.has(host2) || port !== void 0 && !options.ports.includes(port))) throw new SecurityError(403, "公开面板只接受管理员预设的目标和端口。");
  }
  const http = mode === "http" ? parseHttpTarget(target) : null, tcp = mode === "tcp" ? parseHostPort(target) : null;
  const host = mode === "carriers" ? "" : http?.host ?? tcp?.host ?? (mode === "dns" ? asDomain(target) : normalizeHost(target));
  if (host) gate(host, http?.port ?? tcp?.port);
  if (options.publicMode && http && !/^https?:\/\/[^/?#]+\/$/.test(http.url)) throw new SecurityError(403, "公开 HTTP 测试只支持目标根路径。");
  if (!(await client.listNodes()).some((n) => n.id === node)) throw new SecurityError(404, "节点不在线或不在此 Worker 的可见范围。");
  const deadline = Date.now() + 105e3;
  let taskCount = 0;
  async function send(task, ms2 = 12e3) {
    const remain = deadline - Date.now();
    if (remain < 1200) throw new SecurityError(504, "诊断已达到总时限。");
    if (++taskCount > 64) throw new SecurityError(429, "单次诊断任务数已达上限。");
    const release = acquireTaskSlot(limits2);
    try {
      const v = await client.runTask(node, task, Math.min(ms2, remain));
      release();
      return v;
    } catch (e) {
      if (hasCode(e, "PROBE_FAILED", "NATIVE_DISABLED", "EXECUTE_DISABLED", "EXECUTE_DENIED", "TOOL_DENIED", "TOOL_TIMEOUT", "TOOL_UNAVAILABLE", "TOOL_MISSING", "TOOL_FAILED", "DATA_TRUNCATED", "NODE_OFFLINE", "QUEUE_FULL", "TASK_FAILED")) release();
      throw e;
    }
  }
  const tool = async (cmd, args, ms2 = 2e4) => {
    const v = await send({ execute: { cmd, args } }, ms2);
    if (typeof v !== "string") throw new Error("Unexpected execute result");
    return v;
  };
  async function ping(ip2, count) {
    const samples = [];
    for (let i = 0; i < count; i++) try {
      samples.push(parseNativePing({ ping: await send({ ping: ip2 }) }));
    } catch (e) {
      if (hasCode(e, "PROBE_FAILED")) samples.push(null);
      else throw e;
    }
    return summarizePing(samples);
  }
  async function trace(ip2, brief = false) {
    const max = brief ? "18" : "30", choices = [
      ["nexttrace", ["--json", "-M", "--no-rdns", "--language", "cn", "--queries", "1", "--max-hops", max, "--timeout", "1000", ip2], parseNexttrace],
      ["mtr", ["-n", "-r", "-w", "-z", "-c", brief ? "2" : "5", "--max-ttl", max, "--json", ip2], parseMtr],
      ["traceroute", ["-n", "-m", max, "-q", "1", "-w", "1", ip2], parseTraceroute]
    ];
    for (const [which, argv, parse] of choices) {
      let output;
      try {
        output = await tool(which, [...argv], 35e3);
      } catch (e) {
        if (which === "traceroute" || !hasCode(e, "TOOL_UNAVAILABLE", "TOOL_MISSING", "TOOL_FAILED")) throw e;
        continue;
      }
      let hops;
      try {
        hops = parse(output);
      } catch (e) {
        if (/permission denied|operation not permitted|insufficient permissions/i.test(output)) throw new NodeGetError("TOOL_DENIED");
        if (/\btimed out\b|\bdeadline exceeded\b|\boperation timeout\b/i.test(output)) throw new NodeGetError("TOOL_TIMEOUT");
        if (which === "traceroute") throw e;
        continue;
      }
      await enrich(hops, env.ASN_ENRICHMENT === "ripe");
      return { source: which, hops, notice: which === "nexttrace" ? "" : "已回退至 " + which + "；上游未返回的 ASN 和地理位置保留为空。" };
    }
    throw new Error("trace");
  }
  if (mode === "carriers") {
    const rows = await mapLimit(options.carriers, 3, async (p) => {
      let avgMs = null, lossPercent = null;
      let asns = [], notice = "";
      try {
        const ip2 = await resolvePublic(p.target, lookup), stats = await ping(ip2, 3);
        avgMs = stats.avgMs;
        lossPercent = stats.lossPct;
        const path = await trace(ip2, true);
        asns = path.hops.map((h) => h.asn).filter((a, i, r) => !!a && a !== r[i - 1]);
        if (!asns.length) notice = "路径未报告 ASN。";
      } catch (e) {
        notice = publicError(e).error;
      }
      return { ...p, avgMs, lossPercent, asns, notice };
    });
    return { mode, node, source: "ping + traceroute", rows };
  }
  if (mode === "dns") {
    let native = false;
    const nativeDns = async (resolver) => parseNativeDns({ dns: await send({ dns: { domain: host, record_types: ["a", "aaaa"], dns_server: resolver + ":53" } }) }, resolver, host);
    const dig = async (ip2) => parseDig(await tool("dig", ["-r", "+tries=1", "+time=2", "+noall", "+comments", "+answer", "@" + ip2, host + ".", "A", host + ".", "AAAA"]), ip2);
    const attempt = async (ip2) => {
      try {
        return native ? await nativeDns(ip2) : await dig(ip2);
      } catch (e) {
        if (!native && hasCode(e, "EXECUTE_DISABLED", "EXECUTE_DENIED", "TOOL_UNAVAILABLE", "TOOL_MISSING")) {
          native = true;
          try {
            return await nativeDns(ip2);
          } catch (ex) {
            e = ex;
          }
        }
        if (e instanceof SecurityError || hasCode(e, "NATIVE_DISABLED", "RPC_DENIED", "NODE_OFFLINE", "QUEUE_FULL")) throw e;
        return { resolver: ip2, status: "ERROR", answers: [] };
      }
    };
    const first = await attempt(RESOLVERS[0]), sources = [first, ...await mapLimit(RESOLVERS.slice(1), 3, attempt)];
    return { mode, node, target: host, source: native ? "NodeGet dns" : "dig", ...compareDns(sources), notice: native ? "已改用原生 DNS；各解析器仍独立查询，但原生结果不含 TTL。" : "" };
  }
  if (http) {
    const pinned = await resolvePublic(host, lookup);
    let agentDns = null, ip2 = pinned;
    if (!isPublicIP(host)) {
      try {
        const rows = await send({ dns: { domain: host, record_types: ["a", "aaaa"], dns_server: null } });
        const answers = parseNativeDns({ dns: rows }, "system", host).answers;
        ip2 = await resolvePublic(host, async () => answers.filter((a) => a.type === "A" || a.type === "AAAA").map((a) => a.value));
        const selected = answers.find((a) => a.value === ip2);
        agentDns = selected?.timeMs ?? null;
      } catch (e) {
        if (!hasCode(e, "NATIVE_DISABLED")) throw e;
      }
    }
    const names2 = ["http_code", "http_version", "remote_ip", "time_namelookup", "time_connect", "time_appconnect", "time_starttransfer", "time_total"];
    const format = "{" + names2.map((n) => '"' + n + '":"%{' + n + '}"').join(",") + "}";
    const args = ["-q", "--noproxy", "*", "--globoff", "--silent", "--show-error", "--proto", "=http,https", "--max-redirs", "0", "--connect-timeout", "4", "--max-time", "10", "--head", "--output", "/dev/null", "--write-out", format];
    if (!isPublicIP(host)) args.push("--resolve", host + ":" + http.port + ":" + formatIP(ip2));
    args.push("--", http.url);
    try {
      const r = parseCurl(await tool("curl", args));
      if (!r.ip || normalizeHost(r.ip) !== ip2) throw new Error("unexpected peer");
      return { mode, node, target: http.url, source: "curl", ...r, dnsMs: agentDns, notice: agentDns === null ? isPublicIP(host) ? "IP 直连，无 DNS 阶段。" : "探针未提供 DNS 耗时，已固定 Worker 校验过的公网地址。" : "DNS 为探针独立查询耗时；其余阶段为固定解析 IP 后的 HEAD 请求。TTFB 和总耗时从 curl 启动计，不含前置 DNS。" };
    } catch (e) {
      if (!hasCode(e, "EXECUTE_DISABLED", "EXECUTE_DENIED", "TOOL_UNAVAILABLE", "TOOL_MISSING")) throw e;
      const value = parseNativeTcp({ tcp_ping: await send({ tcp_ping: formatIP(ip2) + ":" + http.port }) });
      return { mode, node, target: http.url, source: "tcp_ping", status: null, version: null, ip: ip2, dnsMs: agentDns, tcpMs: value.latencyMs, tlsMs: null, ttfbMs: null, totalMs: null, waitMs: null, transferMs: null, notice: "此节点无法执行 curl。原生 http_ping 不能固定域名或禁止重定向；仅验证 TCP 握手，不代表 HTTP/TLS 成功。" };
    }
  }
  const ip = await resolvePublic(host, lookup);
  if (tcp) {
    try {
      return { mode, node, target, ip, source: "tcp_ping", ...parseNativeTcp({ tcp_ping: await send({ tcp_ping: formatIP(ip) + ":" + tcp.port }) }) };
    } catch (e) {
      if (hasCode(e, "PROBE_FAILED")) return { mode, node, target, ip, source: "tcp_ping", connected: false, latencyMs: null };
      throw e;
    }
  }
  if (mode === "ping") return { mode, node, target: host, ip, source: "ping", ...await ping(ip, 5) };
  return { mode, node, target: host, ip, ...await trace(ip) };
}

// src/peer.ts
var uuid2 = (value) => typeof value === "string" && value.length === 36 && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value);
var record3 = (o) => !!o && typeof o === "object" && !Array.isArray(o);
function publicLiteral(v, ipv62) {
  return typeof v === "string" && v.includes(":") === ipv62 && isPublicIP(v) ? normalizeHost(v) : null;
}
function explicitAddresses(p) {
  if (!record3(p) || Object.keys(p).some((k) => k !== "ipv4" && k !== "ipv6")) return null;
  const ipv4 = publicLiteral(p.ipv4, false), ipv62 = publicLiteral(p.ipv6, true);
  if ("ipv4" in p && !ipv4 || "ipv6" in p && !ipv62 || !ipv4 && !ipv62) return null;
  return { ipv4, ipv6: ipv62 };
}
function overrides(raw) {
  const map = /* @__PURE__ */ new Map();
  if (raw === void 0 || raw === "") return map;
  try {
    if (typeof raw !== "string" || raw.length > 65536) throw 0;
    const value = JSON.parse(raw);
    if (!record3(value) || Object.keys(value).length > 1024) throw 0;
    for (const [id, p] of Object.entries(value)) {
      if (!uuid2(id) || map.has(id.toLowerCase())) throw 0;
      const parsed = explicitAddresses(p);
      if (!parsed) throw 0;
      map.set(id.toLowerCase(), parsed);
    }
    return map;
  } catch {
    throw new SecurityError(503, "PEER_TARGETS 配置无效：目标必须是对应地址族的公网 IP。");
  }
}
var pending = /* @__PURE__ */ new Map();
var leaseMs = 6e5;
function reservePeer(id, limits2) {
  const now = Date.now();
  for (const [key, until2] of pending) if (until2 <= now) pending.delete(key);
  if (pending.has(id)) throw new SecurityError(429, "该目标探针正在获取地址，请稍后再试。");
  const release = acquireTaskSlot(limits2);
  const until = now + leaseMs;
  pending.set(id, until);
  return () => {
    if (pending.get(id) === until) pending.delete(id);
    release();
  };
}
async function resolvePeer(input, env, client, limits2) {
  if (typeof env.ACCESS_PASSCODE !== "string" || !env.ACCESS_PASSCODE) throw new SecurityError(403, "公开模式不提供探针互测地址。");
  if (!record3(input) || Object.keys(input).some((k) => k !== "node" && k !== "peer" && k !== "override") || !uuid2(input.node) || !uuid2(input.peer)) throw new TargetError("请指定两个有效的探针 UUID。");
  const custom = Object.hasOwn(input, "override") ? explicitAddresses(input.override) : null;
  if (Object.hasOwn(input, "override") && !custom) throw new TargetError("自定义入站地址必须是对应地址族的公网 IP，至少填写一个地址。");
  const source = input.node.toLowerCase(), target = input.peer.toLowerCase();
  if (source === target) throw new TargetError("请选取另一台探针作为目标。");
  const allowed = new Set((await client.listNodes()).map((n) => n.id));
  if (!allowed.has(source) || !allowed.has(target)) throw new SecurityError(404, "探针不在线或不在此 Worker 的可见范围。");
  if (custom) return { ...custom, source: "custom" };
  const configured = overrides(env.PEER_TARGETS).get(target);
  if (configured) return { ...configured, source: "override" };
  const release = reservePeer(target, limits2);
  let result;
  try {
    result = await client.lookupAgentIP(target);
    release();
  } catch (e) {
    if (e instanceof NodeGetError && ["NATIVE_DISABLED", "IP_DENIED", "TASK_FAILED", "NODE_OFFLINE", "QUEUE_FULL"].includes(e.code)) release();
    if (e instanceof NodeGetError && e.code === "NATIVE_DISABLED") throw new SecurityError(403, "目标探针未开启 allow_ip（或 allow_task_type 中的 ip）；也可配置 PEER_TARGETS。");
    throw e;
  }
  const ipv4 = publicLiteral(result[0], false), ipv62 = publicLiteral(result[1], true);
  if (!ipv4 && !ipv62) throw new SecurityError(422, "目标探针未返回可用的公网 IPv4/IPv6；请配置 PEER_TARGETS。");
  return { ipv4, ipv6: ipv62, source: "ip" };
}

// src/ui/index.ts
var renderPage = () => `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="theme-color" content="#0a0d12">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-jqsdw06GA7CbfJE0NLyUhqVSPpVRU++wAtNNjW7u1vY='; style-src 'sha256-pik4uxiAVRoTTWEZMM9KebVhKPF7++ILnCm8oqXKa3M=' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'">
  <meta name="referrer" content="no-referrer">
  <title>Looking Glass · NodeGet</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%2032%2032%22%3E%3Crect%20x%3D%221.5%22%20y%3D%221.5%22%20width%3D%2229%22%20height%3D%2229%22%20rx%3D%227%22%20fill%3D%22%2309090b%22%20stroke%3D%22%2327272a%22%2F%3E%3Cpath%20d%3D%22M7%2017.5h4.2l2.6-6.4%203.6%2012.2%202.8-7.4H25%22%20fill%3D%22none%22%20stroke%3D%22%23fafafa%22%20stroke-width%3D%222%22%20stroke-linecap%3D%22round%22%20stroke-linejoin%3D%22round%22%2F%3E%3C%2Fsvg%3E">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap">
  <style>:root {
  color-scheme: light;
  --bg: #fafafa;
  --card: #fff;
  --field: #f4f4f5;
  --inset: #f4f4f5;
  --border: #e4e4e7;
  --hair: #e4e4e7;
  --ink: #09090b;
  --muted: #71717a;
  --sub: #a1a1aa;
  --btn: #09090b;
  --btn-ink: #fff;
  --btn-hover: #27272a;
  --tab: #f4f4f5;
  --tab-on: #18181b;
  --tab-on-ink: #fafafa;
  --ok: #16a34a;
  --ok-bg: #f0fdf4;
  --warn: #b45309;
  --warn-bg: #fffbeb;
  --bad: #be123c;
  --bad-bg: #fff1f2;
  --fast: #15803d;
  --medium: #b45309;
  --slow: #c2410c;
  --timeout: #a1a1aa;
  --bar: #e4e4e7;
  --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", sans-serif;
  --mono: "JetBrains Mono", "Cascadia Mono", "Cascadia Code", "Consolas", "SF Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, "PingFang SC", "Microsoft YaHei", monospace;
  --ctl: 38px;
  --radius: 8px;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme]) {
    color-scheme: dark;
    --bg: #09090b;
    --card: #0f0f12;
    --field: #111114;
    --inset: #09090b;
    --border: rgba(255, 255, 255, .08);
    --hair: rgba(255, 255, 255, .08);
    --ink: #fafafa;
    --muted: #a1a1aa;
    --sub: #71717a;
    --btn: #fafafa;
    --btn-ink: #09090b;
    --btn-hover: #e4e4e7;
    --tab: transparent;
    --tab-on: #27272a;
    --tab-on-ink: #fafafa;
    --ok: #4ade80;
    --ok-bg: rgba(74, 222, 128, .08);
    --warn: #fbbf24;
    --warn-bg: rgba(251, 191, 36, .08);
    --bad: #fb7185;
    --bad-bg: rgba(251, 113, 133, .1);
    --fast: #4ade80;
    --medium: #fbbf24;
    --slow: #fb923c;
    --timeout: #71717a;
    --bar: #27272a;
  }
}
:root[data-theme=light] {
  color-scheme: light;
  --bg: #fafafa;
  --card: #fff;
  --field: #f4f4f5;
  --inset: #f4f4f5;
  --border: #e4e4e7;
  --hair: #e4e4e7;
  --ink: #09090b;
  --muted: #71717a;
  --sub: #a1a1aa;
  --btn: #09090b;
  --btn-ink: #fff;
  --btn-hover: #27272a;
  --tab: #f4f4f5;
  --tab-on: #18181b;
  --tab-on-ink: #fafafa;
  --ok: #16a34a;
  --ok-bg: #f0fdf4;
  --warn: #b45309;
  --warn-bg: #fffbeb;
  --bad: #be123c;
  --bad-bg: #fff1f2;
  --fast: #15803d;
  --medium: #b45309;
  --slow: #c2410c;
  --timeout: #a1a1aa;
  --bar: #e4e4e7;
}
:root[data-theme=dark] {
  color-scheme: dark;
  --bg: #09090b;
  --card: #0f0f12;
  --field: #111114;
  --inset: #09090b;
  --border: rgba(255, 255, 255, .08);
  --hair: rgba(255, 255, 255, .08);
  --ink: #fafafa;
  --muted: #a1a1aa;
  --sub: #71717a;
  --btn: #fafafa;
  --btn-ink: #09090b;
  --btn-hover: #e4e4e7;
  --tab: transparent;
  --tab-on: #27272a;
  --tab-on-ink: #fafafa;
  --ok: #4ade80;
  --ok-bg: rgba(74, 222, 128, .08);
  --warn: #fbbf24;
  --warn-bg: rgba(251, 191, 36, .08);
  --bad: #fb7185;
  --bad-bg: rgba(251, 113, 133, .1);
  --fast: #4ade80;
  --medium: #fbbf24;
  --slow: #fb923c;
  --timeout: #71717a;
  --bar: #27272a;
}

* { box-sizing: border-box; }
html, body { margin: 0; min-height: 100%; -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale; text-rendering: optimizeLegibility; }
body { color: var(--ink); background: var(--bg); font: 13.5px/1.5 var(--sans); font-variant-numeric: tabular-nums; }
[hidden] { display: none !important; }
.shell { width: min(1080px, calc(100% - 40px)); margin-inline: auto; }
.mast { position: sticky; top: 0; z-index: 5; border-bottom: 1px solid var(--border); background: var(--bg); }
.mastrow, .brand, .mast-tools, .copybar, .foot, .tabs, .inputrow, .presets, .access-row, .result-tools, .carrier-head, .preset, .target-mode, .peer-tools, .peer-resolved, .peer-editor-actions { display: flex; align-items: center; }
.mastrow, .foot, .resulthead, .carrier-head, .console-top, .peer-editor-head { justify-content: space-between; }
.mastrow { min-height: 52px; gap: 12px; }
.brand { gap: 8px; min-width: 0; }
.brand-text { display: flex; flex-direction: column; line-height: 1.15; min-width: 0; }
.brand-kicker { font: 600 10px/1.2 var(--mono); letter-spacing: .08em; text-transform: uppercase; color: var(--sub); }
.brand b { font-size: 13.5px; letter-spacing: -.02em; font-weight: 600; white-space: nowrap; }
.logo rect { fill: transparent; stroke: var(--ink); }
.logo path { fill: none; stroke: var(--ink); stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
.mast-tools { gap: 8px; min-width: 0; flex-shrink: 1; }
.mast-tools button { flex-shrink: 0; }
.iconbtn { width: 32px; height: 32px; padding: 0; border: 1px solid var(--border); border-radius: var(--radius); background: var(--card); color: var(--muted); display: grid; place-items: center; }
.iconbtn svg, .lockmark svg { fill: none; stroke: currentColor; stroke-width: 1.7; stroke-linecap: round; stroke-linejoin: round; }
.icon-moon { display: none; }
:root[data-theme=dark] .icon-sun { display: none; }
:root[data-theme=dark] .icon-moon { display: block; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme]) .icon-sun { display: none; }
  :root:not([data-theme]) .icon-moon { display: block; }
}
:root[data-theme=light] .icon-sun { display: block; }
:root[data-theme=light] .icon-moon { display: none; }

.console, .results { margin-top: 16px; }
.console-top { display: flex; gap: 16px; align-items: flex-end; margin-bottom: 14px; }
h1, h2, h3, p { margin: 0; }
h1 { font-size: 18px; line-height: 1.3; letter-spacing: -.03em; font-weight: 600; overflow-wrap: anywhere; }
h2 { font-size: 14px; line-height: 1.35; letter-spacing: -.02em; font-weight: 600; }
.intro, .muted, .access p, .note, .result-sub { color: var(--muted); font-size: 12px; }
.intro { margin-top: 4px; }
.nodebox { min-width: 196px; }
.nodebox label, .targetbox label, #copyFallback label, .peer-row label, .peer-editor-fields label { display: block; margin-bottom: 5px; font-size: 11px; color: var(--muted); }
.live-dot { display: inline-block; width: 6px; height: 6px; margin: 0 6px 1px 0; border-radius: 50%; background: var(--ok); }
input, select, button, textarea { font: inherit; color: var(--ink); }
input, select, textarea { width: 100%; background: var(--inset); border: 1px solid var(--hair); border-radius: var(--radius); padding: 8px 10px; min-height: var(--ctl); }
select { padding-right: 26px; }
button { cursor: pointer; }
button:disabled, select:disabled { opacity: .45; cursor: default; }
:focus-visible { outline: 2px solid color-mix(in srgb, var(--ink) 55%, transparent); outline-offset: 2px; }
.tabs-wrap { position: relative; margin: 0 0 12px; }
.tabs { gap: 2px; overflow-x: auto; padding: 2px 10px; scrollbar-width: none; }
.tabs::-webkit-scrollbar { display: none; }
.tab { flex: 0 0 auto; white-space: nowrap; border: 0; background: var(--tab); color: var(--muted); padding: 6px 10px; border-radius: var(--radius); font-size: 12.5px; font-weight: 500; min-height: 32px; }
.tab[aria-selected=true] { background: var(--tab-on); color: var(--tab-on-ink); }
.tab:hover { color: var(--ink); }
.tab[aria-selected=true]:hover { color: var(--tab-on-ink); }
.card { border: 1px solid var(--border); border-radius: 12px; background: var(--card); padding: 16px 18px; }
.muted { margin: 0 0 12px; }
.scope { min-width: 0; overflow: hidden; text-overflow: ellipsis; font-size: 11px; color: var(--muted); border: 1px solid var(--border); border-radius: 999px; padding: 3px 8px; background: var(--card); white-space: nowrap; }
.inputrow { gap: 8px; align-items: stretch; }
.targetbox { flex: 1; min-width: 0; }
.targetbox input { font: 13px/1.4 var(--mono); min-height: var(--ctl); background: var(--inset); }
.primary, .secondary, .linkbtn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; font-weight: 600; border-radius: var(--radius); padding: 8px 12px; white-space: nowrap; min-height: var(--ctl); }
.primary { background: var(--btn); color: var(--btn-ink); border: 1px solid transparent; }
.primary:not(:disabled):hover { background: var(--btn-hover); }
.play { fill: currentColor; flex: 0 0 auto; }
.secondary, .linkbtn { border: 1px solid var(--hair); background: transparent; color: var(--ink); }
.secondary:hover, .linkbtn:hover, .preset:hover { border-color: var(--muted); }
.start, .inputrow .secondary { min-height: var(--ctl); }
.start { padding-inline: 14px; }
.presets { flex-wrap: wrap; gap: 6px; margin-top: 12px; }
.presets:empty { display: none; }
.preset { gap: 8px; border: 1px solid var(--border); background: transparent; color: var(--ink); border-radius: var(--radius); font-size: 12px; padding: 5px 8px; min-height: 30px; }
.preset-name { font-weight: 500; }
.preset-value { font: 12px var(--mono); color: var(--muted); }
.presets small { font-size: 12px; color: var(--muted); margin-right: 2px; align-self: center; }

.results { margin-bottom: 8px; }
.resulthead { display: flex; gap: 12px; align-items: flex-start; border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 12px; }
.result-copy { min-width: 0; }
.result-sub { margin-top: 3px; font-family: var(--sans); font-variant-numeric: tabular-nums; }
.result-tools { gap: 8px; flex-shrink: 0; }
.copybar { gap: 6px; }
.copybar select, .copybar button, .linkbtn { font-size: 12px; padding: 5px 8px; width: auto; min-height: 30px; }
.status { display: inline-flex; align-items: center; gap: 6px; max-width: 280px; padding: 3px 8px; border: 1px solid var(--border); border-radius: 999px; background: var(--field); color: var(--muted); font-size: 11px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.status:before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: var(--sub); flex: 0 0 auto; }
.status.run:before { background: var(--ink); animation: pulse 1s ease-in-out infinite; }
.status.ok:before { background: var(--ok); }
.status.error { border-color: color-mix(in srgb, var(--bad) 35%, var(--border)); color: var(--bad); background: var(--bad-bg); }
.status.error:before { background: var(--bad); }
@keyframes pulse { 50% { opacity: .35; } }
@media (prefers-reduced-motion: reduce) { .status.run:before { animation: none; } }
.idle, .running { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 6px; color: var(--muted); min-height: 108px; text-align: center; }
.idle b, .running b { font: 600 11px var(--mono); letter-spacing: .08em; color: var(--sub); }
.callout { margin: 12px 0; padding: 8px 10px; border: 1px solid var(--border); border-radius: var(--radius); background: var(--field); color: var(--muted); font-size: 12.5px; overflow-wrap: anywhere; }
.callout.warn { border-color: color-mix(in srgb, var(--warn) 30%, var(--border)); background: var(--warn-bg); color: var(--warn); }
.gate-shell { min-height: calc(100vh - 120px); display: flex; flex-direction: column; align-items: center; justify-content: center; padding-block: 24px; }
.gate-card, .gate-shell .access { display: grid; width: min(420px, 100%); gap: 14px; padding: 22px 20px; }
.gate-shell #bootNotice { width: min(420px, 100%); }
.checking p, .remember-box p { color: var(--muted); font-size: 12px; margin: 6px 0 0; }
.remember-box label { display: flex; align-items: center; gap: 8px; cursor: pointer; font-size: 13px; font-weight: 600; }
.remember-box input { width: 16px; height: 16px; min-height: 16px; padding: 0; margin: 0; accent-color: var(--btn); cursor: pointer; }
.logout { white-space: nowrap; font-size: 12px; padding: 6px 9px; min-height: 32px; }
#app[hidden] { display: none !important; }
.lockmark { width: 36px; height: 36px; border: 1px solid var(--border); border-radius: 10px; display: grid; place-items: center; color: var(--muted); }
.access-row { gap: 8px; }
.access-row input { font-family: var(--mono); }
.metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(112px, 1fr)); gap: 8px; margin: 0 0 12px; }
.metric { border: 1px solid var(--border); border-radius: 10px; padding: 9px 10px; min-width: 0; background: var(--field); }
.metric small { display: block; color: var(--muted); font-size: 11px; }
.metric strong { display: block; margin-top: 2px; font: 600 14px/1.4 var(--mono); overflow-wrap: anywhere; }
.metric.lead { background: var(--card); border-color: color-mix(in srgb, var(--ink) 16%, var(--border)); }
.metric.lead strong { font-size: 18px; }
.metric.ok strong, .num.ok, .badge.ok { color: var(--ok); }
.metric.warn strong, .num.warn { color: var(--warn); }
.metric.bad strong, .num.bad { color: var(--bad); }
.metric.fast strong, .num.fast { color: var(--ink); }
.metric.medium strong, .num.medium { color: var(--medium); }
.metric.slow strong, .num.slow { color: var(--slow); }
.metric.timeout strong, .num.timeout { color: var(--timeout); }
.badge { display: inline-flex; align-items: center; border-radius: 999px; padding: 1px 7px; font: 600 11px/1.4 var(--mono); border: 1px solid var(--border); background: transparent; }
.badge.ok { border-color: color-mix(in srgb, var(--ok) 35%, var(--border)); background: var(--ok-bg); }
.badge.warn { border-color: color-mix(in srgb, var(--warn) 35%, var(--border)); background: var(--warn-bg); color: var(--warn); }
.badge.bad { border-color: color-mix(in srgb, var(--bad) 35%, var(--border)); background: var(--bad-bg); color: var(--bad); }
.scroll { max-width: 100%; overflow-x: auto; scrollbar-width: thin; }
table { border-collapse: collapse; width: 100%; text-align: left; }
th, td { padding: 7px 8px; border-bottom: 1px solid var(--border); vertical-align: middle; }
th { font-size: 11px; color: var(--muted); font-weight: 500; white-space: nowrap; }
td { font: 13px/1.45 var(--mono); overflow-wrap: anywhere; }
table.hops td { overflow-wrap: normal; }
table.hops td:nth-child(2), table.hops .rtt-val { white-space: nowrap; }
table.hops td:nth-child(3) { font-family: var(--sans); }
table.hops td:nth-child(3) .tag { font-family: var(--mono); }
tr:last-child td { border-bottom: 0; }
.ttl { color: var(--sub); }
.rtt-cell { min-width: 148px; }
.rtt { display: grid; grid-template-columns: minmax(48px, 1fr) auto; gap: 8px; align-items: center; }
.rtt svg, .stage svg { width: 100%; height: 6px; display: block; }
.rtt-val { font: 13px var(--mono); text-align: right; white-space: nowrap; }
.tag { display: inline-flex; font: 600 11px/1.4 var(--mono); white-space: nowrap; border: 1px solid var(--border); border-radius: 6px; padding: 1px 6px; background: transparent; color: var(--muted); }
.tag.c0, .tag.c3 { color: var(--ink); border-color: color-mix(in srgb, var(--ink) 18%, var(--border)); }
.tag.c1, .tag.c4 { color: var(--ink); }
.tag.c2, .tag.c5 { color: var(--muted); }
.hop-loc { display: block; margin-top: 2px; font: 12px var(--sans); color: var(--muted); }
.stage { display: grid; grid-template-columns: 72px 1fr 72px; gap: 10px; align-items: center; margin: 7px 0; font: 12.5px/1.45 var(--mono); }
.stage span:last-child { text-align: right; }
.stage line, .rtt-track { stroke: var(--bar); stroke-width: 6; }
.stage rect, .rtt-fill { fill: var(--ink); }
.rtt-fill.medium, .spark-fill.medium { fill: var(--medium); }
.rtt-fill.slow, .spark-fill.slow { fill: var(--slow); }
.rtt-fill.timeout, .spark-fill.timeout { fill: var(--timeout); }
.spark { margin: 0 0 12px; padding: 10px 10px 8px; border: 1px solid var(--border); border-radius: 10px; background: var(--field); }
.spark-bars, .spark-axis { display: flex; align-items: flex-end; }
.spark-bars { height: 56px; border-bottom: 1px solid var(--border); gap: 6px; }
.spark-col { flex: 1; min-width: 0; height: 100%; display: flex; align-items: flex-end; justify-content: center; }
.spark-col svg { width: min(28px, 80%); height: 100%; display: block; }
.spark-axis { margin-top: 6px; gap: 6px; }
.spark-axis span { flex: 1; text-align: center; font: 11px var(--mono); color: var(--sub); }
.spark-fill.fast { fill: var(--ink); }
.spark-miss, .spark-axis .spark-miss { color: var(--bad); }
.carriers { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
.carrier { border: 1px solid var(--border); border-radius: 10px; padding: 10px; background: var(--field); min-width: 0; }
.carrier h3 { margin: 0; font-size: 13px; font-weight: 600; }
.carrier-list { display: flex; flex-direction: column; gap: 8px; margin-top: 8px; }
.carrier-row { padding: 8px 0 0; border-top: 1px solid var(--border); }
.carrier-row:first-child { border-top: 0; padding-top: 0; }
.carrier-city { font-size: 12px; color: var(--muted); }
.carrier-stats { display: flex; justify-content: space-between; gap: 8px; margin-top: 2px; font: 600 13px var(--mono); }
.path { margin-top: 3px; font: 12px/1.4 var(--mono); color: var(--muted); overflow-wrap: anywhere; }
.note { margin: 8px 0; }
.foot { padding: 16px 0 24px; gap: 10px; border-top: 1px solid var(--border); margin-top: 18px; font-size: 12px; color: var(--sub); }
.sr { position: absolute; height: 1px; width: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
textarea { font-family: var(--mono); }
#copyFallback { margin-top: 12px; }

/* Peer diagnostics stay grouped above the shared target/start row. */
.peer-panel { display: grid; gap: 10px; margin: 0 0 12px; min-width: 0; }
.target-mode { gap: 0; width: fit-content; max-width: 100%; padding: 3px; border: 1px solid var(--hair); border-radius: 10px; background: var(--field); }
.segbtn { border: 0; background: transparent; color: var(--muted); min-height: 30px; padding: 5px 12px; border-radius: 7px; font-size: 12.5px; font-weight: 600; }
.segbtn[aria-pressed=true] { background: var(--tab-on); color: var(--tab-on-ink); }
.segbtn:hover { color: var(--ink); }
.segbtn[aria-pressed=true]:hover { color: var(--tab-on-ink); }
.peer-pick { display: grid; gap: 10px; min-width: 0; padding: 12px; border: 1px solid var(--hair); border-radius: 10px; background: var(--field); }
.peer-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: end; gap: 8px; min-width: 0; }
.peer-row label { margin: 0 0 6px; grid-column: 1 / -1; }
.peer-row select { min-width: 0; width: 100%; background: var(--card); }
.peer-row .secondary { justify-self: end; }
.peer-row .secondary, .peer-tools .secondary { font-size: 12px; padding: 8px 10px; }
.peer-tools { gap: 8px; flex-wrap: wrap; }
.peer-resolved { gap: 8px; flex-wrap: wrap; min-width: 0; }
.peer-hint, .peer-status { font-size: 12px; color: var(--muted); overflow-wrap: anywhere; margin: 0; }
.peer-status.error { color: var(--bad); }
.peer-addresses { display: flex; flex-wrap: wrap; gap: 6px; min-width: 0; }
.peer-addresses button { max-width: 100%; overflow-wrap: anywhere; white-space: normal; display: inline-flex; align-items: center; flex-wrap: wrap; gap: 6px; text-align: left; min-height: 32px; background: var(--card); }
.peer-addresses button[aria-pressed=true] { border-color: var(--btn); background: var(--tab-on); color: var(--tab-on-ink); }
.peer-family { font-size: 11px; font-weight: 600; }
.peer-address { font-family: var(--mono); font-size: 12px; }
.peer-source { display: inline-flex; align-items: center; min-height: 24px; padding: 2px 8px; border: 1px solid var(--hair); border-radius: 999px; color: var(--muted); font-size: 11px; background: var(--card); }
.peer-settings.configured { border-color: var(--ink); color: var(--ink); }
.peer-editor { display: grid; gap: 10px; padding: 12px; border: 1px solid var(--hair); border-radius: 10px; background: var(--card); min-width: 0; }
.peer-editor-head { display: flex; align-items: flex-start; gap: 12px; }
.peer-editor h3 { margin: 0 0 2px; font-size: 13px; font-weight: 600; }
.peer-editor-name { font-size: 12px; color: var(--muted); overflow-wrap: anywhere; }
.peer-local { flex: none; padding: 2px 7px; border: 1px solid var(--hair); border-radius: 999px; color: var(--muted); font-size: 11px; }
.peer-editor-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px 12px; }
.peer-editor-fields input { font-family: var(--mono); min-width: 0; background: var(--inset); }
.peer-editor-actions { gap: 8px; flex-wrap: wrap; }
.peer-editor-actions button { font-size: 12px; }
.peer-editor[aria-busy=true] { cursor: progress; }
.peer-clear-all { display: flex; flex-direction: column; gap: 8px; }
.peer-clear-all > .linkbtn { align-self: flex-start; border: none; padding: 0; min-height: 0; color: var(--muted); font-size: 12px; font-weight: 500; }
.peer-clear-confirm { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; color: var(--warn); font-size: 12px; }
.peer-clear-confirm span { flex: 1 1 200px; }
.peer-clear-confirm .secondary { font-size: 12px; padding: 4px 8px; min-height: 28px; }

@media (max-width: 860px) {
  .carriers { grid-template-columns: 1fr; }
  .console-top { flex-direction: column; align-items: stretch; }
  .nodebox { min-width: 0; }
}
@media (max-width: 700px) {
  .shell { width: calc(100% - 20px); }
  .card { padding: 14px 12px; }
  .scope { max-width: 34vw; }
  .brand-kicker { display: none; }
  .foot, .access-row, .inputrow, .resulthead { flex-wrap: wrap; }
  .access-row input, .targetbox, .start { flex: 1 1 100%; }
  .copybar { flex-wrap: wrap; justify-content: flex-end; }
  .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .stage { grid-template-columns: 60px 1fr 64px; gap: 6px; }
  .result-tools { width: 100%; justify-content: space-between; }
  table.hops thead { display: none; }
  table.hops, table.hops tbody, table.hops tr, table.hops td { display: block; width: 100%; }
  table.hops tr { padding: 8px 0; border-bottom: 1px solid var(--border); }
  table.hops td { border: 0; padding: 2px 0; }
  table.hops .rtt { grid-template-columns: auto; justify-content: start; }
  table.hops .rtt svg { display: none; }
  .peer-row { grid-template-columns: minmax(0, 1fr) auto; }
  .peer-resolved { align-items: flex-start; }
  .peer-editor-fields { grid-template-columns: minmax(0, 1fr); }
  .target-mode { width: 100%; }
  .segbtn { flex: 1; }
}

/* v2 console treatment: dense, quiet, and operational. */
:root {
  --bg: #f3f5f7;
  --card: #ffffff;
  --field: #f7f8fa;
  --inset: #eef1f4;
  --border: #dce1e7;
  --hair: #cfd6de;
  --ink: #10151b;
  --muted: #5e6874;
  --sub: #87919d;
  --btn: #13202b;
  --btn-ink: #f8fafc;
  --btn-hover: #223442;
  --tab: #eef1f4;
  --tab-on: #13202b;
  --tab-on-ink: #f8fafc;
  --ok: #147d63;
  --ok-bg: #e8f5f0;
  --warn: #a36112;
  --warn-bg: #fff6e8;
  --bad: #b4233c;
  --bad-bg: #fff0f2;
  --fast: #147d63;
  --medium: #a36112;
  --slow: #b44d1d;
  --timeout: #8b949e;
  --bar: #cfd6de;
  --accent: #147d63;
  --accent-soft: #dcefe9;
  --ctl: 40px;
  --radius: 9px;
}
:root[data-theme=dark], :root:not([data-theme]) {
  --bg: #0a0d12;
  --card: #10151b;
  --field: #131a21;
  --inset: #0b1016;
  --border: #26313c;
  --hair: #34414d;
  --ink: #edf2f7;
  --muted: #9aa6b2;
  --sub: #6f7d8b;
  --btn: #e8eef3;
  --btn-ink: #0b1016;
  --btn-hover: #ffffff;
  --tab: #131a21;
  --tab-on: #e8eef3;
  --tab-on-ink: #0b1016;
  --ok: #43b98a;
  --ok-bg: rgba(67, 185, 138, .12);
  --warn: #e0a34d;
  --warn-bg: rgba(224, 163, 77, .12);
  --bad: #f07d91;
  --bad-bg: rgba(240, 125, 145, .12);
  --fast: #43b98a;
  --medium: #e0a34d;
  --slow: #e28b54;
  --timeout: #758290;
  --bar: #34414d;
  --accent: #43b98a;
  --accent-soft: rgba(67, 185, 138, .12);
}
:root[data-theme=light] {
  --bg: #f3f5f7;
  --card: #ffffff;
  --field: #f7f8fa;
  --inset: #eef1f4;
  --border: #dce1e7;
  --hair: #cfd6de;
  --ink: #10151b;
  --muted: #5e6874;
  --sub: #87919d;
  --btn: #13202b;
  --btn-ink: #f8fafc;
  --btn-hover: #223442;
  --tab: #eef1f4;
  --tab-on: #13202b;
  --tab-on-ink: #f8fafc;
  --ok: #147d63;
  --ok-bg: #e8f5f0;
  --warn: #a36112;
  --warn-bg: #fff6e8;
  --bad: #b4233c;
  --bad-bg: #fff0f2;
  --fast: #147d63;
  --medium: #a36112;
  --slow: #b44d1d;
  --timeout: #8b949e;
  --bar: #cfd6de;
  --accent: #147d63;
  --accent-soft: #dcefe9;
}
html { background: var(--bg); }
body { background: var(--bg); font-size: 13px; letter-spacing: .005em; }
.shell { width: min(1180px, calc(100% - 32px)); }
.mast { position: sticky; background: var(--bg); border-bottom-color: var(--border); }
.mastrow { min-height: 58px; }
.brand { gap: 10px; }
.logo { flex: 0 0 auto; }
.logo rect { stroke: var(--accent); }
.logo path { stroke: var(--ink); }
.brand-kicker, .section-kicker, .readout-label { letter-spacing: .1em; font-size: 9px; color: var(--sub); }
.brand b { font-size: 14px; letter-spacing: -.015em; }
.iconbtn, .secondary, .linkbtn { border-color: var(--hair); background: transparent; }
.iconbtn:hover, .secondary:hover, .linkbtn:hover { border-color: var(--ink); background: var(--field); }
.console, .results { margin-top: 12px; }
.card { border-radius: 10px; border-color: var(--border); background: var(--card); box-shadow: 0 10px 24px rgba(8, 15, 23, .05); }
:root[data-theme=dark] .card, :root:not([data-theme]) .card { box-shadow: 0 14px 28px rgba(0, 0, 0, .18); }
.console { padding: 18px; border-top: 2px solid var(--accent); }
.console-top { align-items: flex-start; margin-bottom: 18px; }
.console-title { min-width: 0; }
.eyebrow { color: var(--accent); font: 600 10px/1.2 var(--mono); letter-spacing: .1em; text-transform: uppercase; margin-bottom: 7px; }
.live-dot { width: 7px; height: 7px; margin-right: 7px; box-shadow: 0 0 0 3px var(--accent-soft); }
.console-title h1 { font-size: clamp(20px, 2.3vw, 26px); letter-spacing: -.045em; }
.intro { margin-top: 7px; max-width: 620px; font-size: 12.5px; }
.console-readout { display: grid; gap: 4px; justify-items: end; padding-top: 4px; font-family: var(--mono); }
.console-readout strong { color: var(--accent); font-size: 12px; letter-spacing: .12em; }
.node-chooser { min-width: 0; padding: 13px 14px; border: 1px solid var(--border); background: var(--field); box-shadow: none; }
.chooser-head { display: flex; justify-content: space-between; gap: 12px; align-items: end; margin-bottom: 10px; }
.chooser-head h2 { margin-top: 3px; font-size: 14px; }
.chooser-summary { color: var(--muted); font: 11px var(--mono); white-space: nowrap; }
.node-groups { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; }
.node-group { min-width: 0; border: 1px solid var(--border); background: var(--card); border-radius: 8px; padding: 8px; }
.node-group-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 7px; }
.node-group-label { font: 600 11px var(--mono); color: var(--muted); }
.node-group-count { color: var(--sub); font: 10px var(--mono); }
.node-chip-list { display: grid; gap: 5px; }
.node-chip { display: flex; align-items: center; gap: 8px; width: 100%; min-width: 0; border: 1px solid transparent; border-radius: 7px; padding: 7px 8px; color: var(--ink); background: transparent; text-align: left; }
.node-chip:hover { background: var(--field); border-color: var(--hair); }
.node-chip.selected { background: var(--accent-soft); border-color: color-mix(in srgb, var(--accent) 45%, var(--border)); }
.node-chip-dot { width: 7px; height: 7px; flex: 0 0 auto; border-radius: 50%; background: var(--ok); }
.node-chip-copy { display: grid; min-width: 0; gap: 2px; }
.node-chip-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; font-weight: 600; }
.node-chip-meta { color: var(--muted); font: 10px var(--mono); }
.native-select-wrap { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
.tabs-wrap { margin: 16px 0 12px; }
.tabs { gap: 4px; padding: 4px; overflow-x: auto; border: 1px solid var(--border); border-radius: 9px; background: var(--field); -webkit-mask-image: none; mask-image: none; }
.tab { min-height: 34px; padding: 7px 13px; border-radius: 6px; font-size: 12px; }
.tab[aria-selected=true] { background: var(--tab-on); color: var(--tab-on-ink); box-shadow: none; }
.mode-heading { display: grid; grid-template-columns: auto auto minmax(0, 1fr); align-items: baseline; gap: 10px; margin-bottom: 10px; }
.mode-code { color: var(--accent); font: 600 10px var(--mono); letter-spacing: .08em; }
.mode-title { font-size: 15px; }
.mode-heading .muted { margin: 0; font-size: 12px; }
.inputrow { gap: 8px; }
.targetbox input { border-color: var(--hair); background: var(--inset); }
.targetbox input:focus, input:focus, select:focus, textarea:focus { border-color: var(--accent); outline-color: var(--accent); }
.primary { background: var(--btn); border-color: var(--btn); }
.primary:not(:disabled):hover { background: var(--btn-hover); border-color: var(--btn-hover); }
.start { min-width: 132px; }
.presets { gap: 5px; margin-top: 10px; }
.presets small { font: 10px var(--mono); letter-spacing: .06em; text-transform: uppercase; }
.preset { min-height: 29px; padding: 5px 8px; border-color: var(--border); background: var(--field); }
.preset-value { font-size: 11px; }
.results { padding: 15px 18px 18px; }
.resulthead { padding-bottom: 12px; margin-bottom: 14px; border-bottom-color: var(--border); }
.result-copy h2 { font-size: 15px; }
.result-sub { margin-top: 4px; }
.status { font-family: var(--mono); border-color: var(--hair); }
.metrics { gap: 7px; margin-bottom: 14px; }
.metric { border-radius: 8px; padding: 9px 10px; background: var(--field); }
.metric small { font-family: var(--mono); letter-spacing: .04em; }
.metric strong { font-variant-numeric: tabular-nums; }
.metric.lead { border-color: color-mix(in srgb, var(--accent) 45%, var(--border)); background: var(--accent-soft); }
.badge, .tag, .line-badge { font-variant-numeric: tabular-nums; }
.line-badge { display: inline-flex; align-items: center; margin: 2px 3px 2px 0; padding: 2px 6px; border-radius: 5px; border: 1px solid var(--hair); color: var(--muted); font: 600 10px/1.3 var(--mono); white-space: nowrap; }
.line-badge.domestic { color: var(--accent); border-color: color-mix(in srgb, var(--accent) 45%, var(--border)); background: var(--accent-soft); }
.line-badge.transit { color: var(--warn); border-color: color-mix(in srgb, var(--warn) 45%, var(--border)); background: var(--warn-bg); }
.trace-topology-card { margin: 0 0 14px; padding: 12px; border: 1px solid var(--border); border-radius: 9px; background: var(--field); }
.trace-topology-head { display: flex; justify-content: space-between; gap: 12px; align-items: end; margin-bottom: 11px; }
.trace-topology-heading { margin-top: 3px; font-size: 14px; }
.trace-topology-note, .trace-raw-note { color: var(--muted); font: 10px var(--mono); }
.trace-flow { display: flex; align-items: stretch; min-width: max-content; overflow-x: auto; padding: 2px 2px 5px; }
.trace-node { width: 148px; min-height: 94px; flex: 0 0 148px; display: grid; align-content: start; gap: 5px; padding: 9px; border: 1px solid var(--hair); border-radius: 8px; background: var(--card); }
.trace-node.loss { border-color: var(--bad); background: var(--bad-bg); }
.trace-node-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.trace-ttl, .trace-state { font: 600 10px var(--mono); letter-spacing: .04em; }
.trace-ttl { color: var(--sub); }
.trace-state.fast { color: var(--fast); }
.trace-state.medium { color: var(--medium); }
.trace-state.slow { color: var(--slow); }
.trace-state.loss { color: var(--bad); }
.trace-ip { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font: 600 12px var(--mono); }
.trace-operator, .trace-location { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--muted); font-size: 11px; }
.trace-location { font-family: var(--sans); }
.trace-link { width: 52px; flex: 0 0 52px; position: relative; display: grid; place-items: center; color: var(--sub); font: 10px var(--mono); }
.trace-link::before { content: ''; width: 100%; height: 1px; background: var(--hair); }
.trace-link::after { content: ''; position: absolute; right: 0; top: 50%; width: 5px; height: 5px; border-top: 1px solid currentColor; border-right: 1px solid currentColor; transform: translateY(-50%) rotate(45deg); }
.trace-link.fast { color: var(--fast); }
.trace-link.medium { color: var(--medium); }
.trace-link.slow { color: var(--slow); }
.trace-link.timeout { color: var(--bad); }
.trace-link-label { position: absolute; top: 7px; white-space: nowrap; }
.trace-raw { margin: 12px 0; border-top: 1px solid var(--border); }
.trace-raw summary { display: flex; justify-content: space-between; align-items: center; gap: 12px; cursor: pointer; padding: 10px 0; color: var(--muted); font-size: 12px; }
.trace-raw summary::marker { color: var(--accent); }
.trace-raw-action { color: var(--accent); font: 10px var(--mono); }
.trace-raw-toolbar { display: flex; justify-content: space-between; gap: 10px; align-items: center; margin-bottom: 7px; }
.trace-raw-toolbar .secondary { min-height: 30px; padding: 5px 8px; font-size: 11px; }
.trace-raw-text { max-height: 220px; overflow: auto; margin: 0; padding: 10px; border: 1px solid var(--border); border-radius: 7px; background: var(--inset); color: var(--muted); font: 11px/1.6 var(--mono); white-space: pre; }
.hops { font-variant-numeric: tabular-nums; }
.hops .hop.timeout { background: var(--bad-bg); box-shadow: inset 3px 0 0 var(--bad); }
.hop.timeout td { color: var(--bad); }
.carriers { gap: 10px; }
.carrier { border-radius: 8px; background: var(--field); }
.path { font-variant-numeric: tabular-nums; }
.idle-mark { display: grid; place-items: center; width: 34px; height: 34px; border: 1px solid var(--accent); border-radius: 7px; color: var(--accent); font: 600 11px var(--mono); }
.idle-hint { color: var(--sub); font: 10px var(--mono); letter-spacing: .08em; }
.loading-skeleton { display: grid; gap: 6px; width: min(280px, 80%); }
.loading-skeleton span { display: block; height: 7px; border-radius: 2px; background: var(--border); animation: loadpulse 1.15s ease-in-out infinite; }
.loading-skeleton span:nth-child(2) { width: 75%; animation-delay: .12s; }
.loading-skeleton span:nth-child(3) { width: 52%; animation-delay: .24s; }
@keyframes loadpulse { 50% { opacity: .35; } }
.peer-panel { padding-top: 2px; }
.peer-pick, .peer-editor { border-color: var(--border); background: var(--field); }
.peer-source { background: var(--card); }
.foot { color: var(--sub); font-family: var(--mono); font-size: 10px; }

@media (max-width: 980px) {
  .node-groups { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 700px) {
  .shell { width: calc(100% - 20px); }
  .mastrow { min-height: 52px; }
  .brand-kicker { display: none; }
  .console, .results { padding-inline: 12px; }
  .console-top { gap: 12px; }
  .console-readout { display: none; }
  .node-groups { grid-template-columns: 1fr; gap: 6px; }
  .node-group { padding: 7px; }
  .node-chip-list { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .chooser-head { align-items: start; flex-direction: column; gap: 4px; }
  .chooser-summary { white-space: normal; }
  .mode-heading { grid-template-columns: auto 1fr; gap: 4px 8px; }
  .mode-heading .muted { grid-column: 1 / -1; margin-top: 2px; }
  .inputrow { display: grid; grid-template-columns: minmax(0, 1fr) auto; }
  .targetbox { grid-column: 1 / -1; }
  .start { min-width: 0; }
  .trace-topology-head, .trace-raw-toolbar { align-items: flex-start; flex-direction: column; }
  .trace-flow { display: grid; min-width: 0; gap: 0; overflow-x: visible; }
  .trace-node { width: 100%; min-height: 0; grid-template-columns: auto minmax(0, 1fr); align-items: center; gap: 6px 9px; }
  .trace-node-head { grid-row: span 2; display: grid; gap: 4px; justify-items: start; }
  .trace-ip { grid-column: 2; }
  .trace-operator, .trace-location { grid-column: 2; }
  .trace-link { width: 100%; height: 26px; display: grid; grid-template-columns: 1fr auto; gap: 8px; }
  .trace-link::before { width: 1px; height: 100%; justify-self: 17px; }
  .trace-link::after { right: auto; left: 15px; top: auto; bottom: 0; transform: rotate(135deg); }
  .trace-link-label { position: static; justify-self: start; }
  .foot { align-items: flex-start; flex-direction: column; }
}
@media (prefers-reduced-motion: reduce) {
  .loading-skeleton span { animation: none; }
}
</style>
</head>
<body>
  <header class="mast"><div class="shell mastrow">
    <div class="brand">
      <svg class="logo" viewBox="0 0 32 32" width="22" height="22" aria-hidden="true"><rect x="1.5" y="1.5" width="29" height="29" rx="7"/><path d="M7 17.5h4.2l2.6-6.4 3.6 12.2 2.8-7.4H25"/></svg>
      <div class="brand-text"><span class="brand-kicker">NODEGET · NETWORK OBSERVABILITY</span><b>Looking Glass</b></div>
    </div>
    <div class="mast-tools">
      <span id="scope" class="scope" hidden></span>
      <button id="logout" class="secondary logout" type="button" hidden>退出登录</button>
      <button id="themeToggle" class="iconbtn" type="button" aria-label="切换到深色主题" title="切换主题">
        <svg class="icon-sun" viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 3v2M12 19v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M3 12h2M19 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>
        <svg class="icon-moon" viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M16.5 13.5A7 7 0 0 1 10 4.2 7.2 7.2 0 1 0 19.8 14a6.8 6.8 0 0 1-3.3-.5z"/></svg>
      </button>
    </div>
  </div></header>
  <main id="gate" class="shell gate-shell" aria-label="面板访问验证">
    <div id="checking" class="card gate-card checking" role="status" aria-live="polite">
      <div class="lockmark" aria-hidden="true"><svg viewBox="0 0 24 24" width="18" height="18"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg></div>
      <div><h2 id="checkingTitle">正在验证访问权限</h2><p id="checkingText">稍候片刻，正在连接 NodeGet 主控。</p></div>
    </div>
    <form id="access" class="card access" hidden>
      <div class="lockmark" aria-hidden="true"><svg viewBox="0 0 24 24" width="18" height="18"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg></div>
      <div class="access-copy"><h2>输入访问口令</h2><p>此面板已锁定。请输入访问口令后继续。</p></div>
      <div class="access-row">
        <label class="sr" for="pass">访问口令</label>
        <input id="pass" type="password" maxlength="256" autocomplete="off" required placeholder="访问口令">
        <button class="primary" type="submit"><svg class="play" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M4.2 2.8v10.4L13 8z"/></svg>解锁面板</button>
      </div>
      <div class="remember-box">
        <label for="remember"><input id="remember" type="checkbox" checked> 记住登录</label>
        <p id="rememberHelp">仅保留有时限的会话令牌，默认 7 天，不保存口令。公用设备请取消勾选。</p>
      </div>
    </form>
    <div id="bootNotice" class="callout" role="status" hidden><span id="bootText"></span> <button type="button" class="linkbtn" id="retry">重新加载</button></div>
    <noscript><p class="callout">诊断面板需要开启 JavaScript。</p></noscript>
  </main>
  <div id="app" hidden inert>
  <main class="shell">
    <div id="nodeNotice" class="callout" role="status" hidden><span id="nodeNoticeText"></span> <button type="button" class="linkbtn" id="nodeRetry">重新加载</button></div>
    <p id="rememberNotice" class="callout" role="status" hidden></p>
    <section class="card console" id="console">
      <div class="console-top">
        <div class="console-title">
          <div class="eyebrow">实时观测 · Looking Glass</div>
          <h1 id="heading">从「<span id="nodeName">节点</span>」发起实时诊断</h1>
          <p class="intro">选择在线探针，查看从这台服务器出发的延迟、解析、路由与回程。</p>
        </div>
      </div>
      <section class="nodebox node-chooser" aria-labelledby="nodePickerTitle">
        <div class="chooser-head">
          <div><span class="section-kicker">来源探针</span><h2 id="nodePickerTitle">选择发起探针</h2></div>
          <span id="nodeSummary" class="chooser-summary">在线节点同步中</span>
        </div>
        <div id="nodeGroups" class="node-groups" role="group" aria-label="按地区分组的在线探针"></div>
        <div class="native-select-wrap"><label for="nodes">精确选择</label><select id="nodes" disabled><option>正在加载节点…</option></select></div>
      </section>
      <div class="tabs-wrap"><nav class="tabs" role="tablist" aria-label="诊断工具" id="tabs"></nav></div>
      <div role="tabpanel" id="panel" tabindex="0">
        <div class="mode-heading"><span class="mode-code" id="modeCode">Ping</span><h2 id="modeTitle">Ping 延迟</h2><p id="modeHelp" class="muted"></p></div>
        <div id="peerPanel" class="peer-panel" hidden>
          <div class="target-mode" id="targetMode" role="group" aria-label="目标方式">
            <button id="modeManual" type="button" class="segbtn" aria-pressed="true">手动输入</button>
            <button id="modePeer" type="button" class="segbtn" aria-pressed="false">探针互测</button>
          </div>
          <div id="peerPick" class="peer-pick" hidden>
            <div class="peer-row">
              <label for="peerNode">目标探针</label>
              <select id="peerNode" disabled aria-describedby="peerHint"><option value="">选择目标探针</option></select>
              <button id="peerSwap" type="button" class="secondary" aria-label="互换源探针和目标探针" title="互换源探针和目标探针" disabled>互换</button>
            </div>
            <div class="peer-tools">
              <button id="peerLookup" type="button" class="secondary" disabled>刷新地址</button>
              <button id="peerSettings" type="button" class="secondary peer-settings" aria-controls="peerEditor" aria-expanded="false" disabled>入站地址</button>
            </div>
            <div class="peer-resolved">
              <div id="peerAddresses" class="peer-addresses" role="group" aria-label="目标探针地址" hidden></div>
              <span id="peerSource" class="peer-source" hidden></span>
            </div>
            <div id="peerStatus" class="peer-status" role="status" hidden></div>
            <p id="peerHint" class="peer-hint">选择另一在线探针，查询其地址并填入目标。仍需手动开始诊断。</p>
            <form id="peerEditor" class="peer-editor" aria-labelledby="peerEditorTitle" hidden>
              <div class="peer-editor-head">
                <div>
                  <h3 id="peerEditorTitle">自定义入站地址</h3>
                  <span id="peerEditorName" class="peer-editor-name"></span>
                </div>
                <span class="peer-local">本浏览器</span>
              </div>
              <p class="peer-hint">至少填写一个公网 IP。留空的地址族不会从出口补齐，设置仅保存在此浏览器。</p>
              <div class="peer-editor-fields">
                <div><label for="peerIn4">IPv4（可选）</label><input id="peerIn4" type="text" spellcheck="false" maxlength="49" autocomplete="off" autocapitalize="off" placeholder="公网 IPv4"></div>
                <div><label for="peerIn6">IPv6（可选）</label><input id="peerIn6" type="text" spellcheck="false" maxlength="49" autocomplete="off" autocapitalize="off" placeholder="公网 IPv6，可带方括号"></div>
              </div>
              <div id="peerEditStatus" class="peer-status" role="status" hidden></div>
              <div class="peer-editor-actions">
                <button id="peerSave" class="primary" type="submit">保存</button>
                <button id="peerRestore" class="secondary peer-restore" type="button">恢复自动获取</button>
                <button id="peerCancel" class="secondary" type="button">取消</button>
              </div>
              <div class="peer-clear-all">
                <button id="peerClearAll" type="button" class="linkbtn">清除设置</button>
                <div id="peerClearConfirm" class="peer-clear-confirm" role="group" aria-label="确认清除全部入站地址" hidden>
                  <span>清除当前 Worker 的全部本地入站地址（含离线探针）？</span>
                  <button id="peerConfirmClear" class="secondary" type="button">确认清除</button>
                  <button id="peerAbortClear" class="secondary" type="button">保留</button>
                </div>
              </div>
            </form>
          </div>
        </div>
        <form id="runForm"><div class="inputrow"><div id="targetbox" class="targetbox"><label class="sr" id="targetLabel" for="target">诊断目标</label><input id="target" type="text" spellcheck="false" maxlength="2048" autocomplete="off" autocapitalize="off" placeholder="例如：1.1.1.1"></div>
          <button id="run" type="submit" class="primary start" disabled><svg class="play" viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><path d="M4.2 2.8v10.4L13 8z"/></svg>开始诊断</button>
          <button id="stop" type="button" class="secondary" hidden>取消</button></div></form>
        <div class="presets" id="presets"></div>
      </div>
    </section>
    <section class="card results" aria-labelledby="resultTitle">
      <div class="resulthead">
        <div class="result-copy">
          <h2 id="resultTitle">诊断报告</h2>
          <p id="resultSub" class="result-sub">尚无测量结果</p>
        </div>
        <div class="result-tools">
          <span id="status" class="status" role="status" aria-live="polite" hidden></span>
          <div class="copybar" id="copybar" hidden><label class="sr" for="format">报告格式</label><select id="format"><option value="md">Markdown</option><option value="text">纯文本</option></select><button id="copy" class="secondary" type="button">复制报告</button></div>
        </div>
      </div>
      <div id="output"></div>
      <div id="copyFallback" hidden><label for="reportText">浏览器未允许写入剪贴板，请手动复制：</label><textarea id="reportText" rows="8" readonly></textarea></div>
    </section>
  </main>
  <footer class="shell foot"><span>NodeGet Looking Glass</span><span>测量来自所选节点，不代表本机网络。</span></footer>
  </div>
  <script>(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const el = (name, value, cls) => {
    const node = document.createElement(name);
    if (value !== undefined) node.textContent = String(value);
    if (cls) node.className = cls;
    return node;
  };
  const regionGroups = [
    { key: 'HK', label: '香港', short: 'HK', match: /香港|香港|hong[\\s-]*kong|\\bhk\\b/i },
    { key: 'JP', label: '日本', short: 'JP', match: /日本|东京|東京|japan|tokyo|\\bjp\\b/i },
    { key: 'US', label: '美国', short: 'US', match: /美国|美國|纽约|紐約|洛杉矶|洛杉磯|united states|new york|los angeles|\\bus\\b|\\busa\\b/i },
    { key: 'EU', label: '欧洲', short: 'EU', match: /德国|德國|西班牙|芬兰|芬蘭|法国|法國|荷兰|荷蘭|英国|瑞典|欧洲|歐洲|germany|spain|finland|france|netherlands|sweden|europe|frankfurt|madrid|helsinki|stockholm|\\bde\\b|\\bes\\b|\\bfi\\b|\\bse\\b/i },
  ];
  function nodeRegion(node) {
    const name = String(node?.name || '');
    return regionGroups.find((group) => group.match.test(name)) || { key: 'OTHER', label: '其他地区', short: '—', match: /$^/ };
  }
  function nodeSort(a, b) {
    const ra = regionGroups.findIndex((group) => group.key === nodeRegion(a).key);
    const rb = regionGroups.findIndex((group) => group.key === nodeRegion(b).key);
    const ai = ra < 0 ? regionGroups.length : ra;
    const bi = rb < 0 ? regionGroups.length : rb;
    if (ai !== bi) return ai - bi;
    const aSwe = /awsswe|瑞典|sweden|stockholm/i.test(String(a?.name || ''));
    const bSwe = /awsswe|瑞典|sweden|stockholm/i.test(String(b?.name || ''));
    if (aSwe !== bSwe) return aSwe ? 1 : -1;
    return String(a?.name || '').localeCompare(String(b?.name || ''), 'zh-Hans');
  }
  const views = {
    ping: ['Ping', 'Ping 延迟', '查看每次探测的响应时间、波动和丢包。', '域名或 IP', '例如：1.1.1.1', 'Ping'],
    tcp: ['TCP', 'TCP 端口握手', '检查从所选节点到目标端口能否建立 TCP 连接。', '主机:端口', '例如：example.com:443 或 [IPv6]:443', 'TCP'],
    http: ['HTTP', 'HTTP / TLS 阶段测速', '分开看 DNS、连接、握手和响应时间。', 'URL 或域名', '例如：https://example.com', 'HTTP'],
    dns: ['DNS', '多源 DNS 对比', '对比不同解析器返回的 IP、TTL 和响应状态。结果不同不等于污染。', '查询域名', '例如：example.com', 'DNS'],
    trace: ['Traceroute', 'Traceroute 路由', '逐跳查看 IP、自治系统、运营商和往返延迟。', '域名或 IP', '例如：1.1.1.1', 'Trace'],
    carriers: ['三网连测', '全国三网一键连测', '对管理员配置的电信、联通和移动目标进行同批测量。', '', '', 'Carriers'],
  };
  let mode = 'ping', nodes = [], shortcuts = [], passcode = '', active = null, initialized = false, report = null, themeLocked = false;
  let session = null, expiryTimer = null, rememberMessage = '';
  let protectedMode = false, peerJob = null, peerResult = null, peerApplied = null, peerModeArmed = false;
  const peerModes = new Set(['http','ping','trace','tcp']);
  // Browser-only preferences. This map never survives a lock screen in memory,
  // and its persistent entries are accessed only after protected bootstrap.
  const inbound = new Map(), volatileInbound = new Set();
  const peerUuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
  const drafts = Object.create(null);
  const bootstrapUrl = new URL(location.href);
  const fragment = new URLSearchParams(bootstrapUrl.hash.replace(/^#\\??/, ''));
  const selectedNode = fragment.get('node');
  const theme = fragment.get('theme');
  const mediaDark = window.matchMedia('(prefers-color-scheme: dark)');
  const currentTheme = () => document.documentElement.dataset.theme || (mediaDark.matches ? 'dark' : 'light');
  function applyTheme(next, persist) {
    document.documentElement.dataset.theme = next;
    const dark = next === 'dark';
    $('themeToggle').setAttribute('aria-label', dark ? '切换到浅色主题' : '切换到深色主题');
    $('themeToggle').setAttribute('aria-pressed', String(dark));
    if (!persist) return;
    themeLocked = true;
    const clean = new URLSearchParams();
    if (selectedNode) clean.set('node', selectedNode);
    clean.set('theme', next);
    const nextUrl = new URL(location.href);
    nextUrl.hash = '?' + clean.toString();
    try { history.replaceState(null, '', nextUrl); } catch { /* sandboxed frame */ }
  }
  if (theme === 'light' || theme === 'dark') { themeLocked = true; applyTheme(theme, false); }
  else applyTheme(mediaDark.matches ? 'dark' : 'light', false);
  mediaDark.addEventListener('change', () => { if (!themeLocked) applyTheme(mediaDark.matches ? 'dark' : 'light', false); });
  $('themeToggle').addEventListener('click', () => applyTheme(currentTheme() === 'dark' ? 'light' : 'dark', true));
  // A dashboard can append credentials to a fragment. Discard rather than
  // forwarding or persisting them. Retain only the two display preferences.
  if ([...fragment.keys()].some((key) => key !== 'node' && key !== 'theme')) {
    const clean = new URLSearchParams();
    if (selectedNode) clean.set('node', selectedNode);
    if (theme === 'light' || theme === 'dark') clean.set('theme', theme);
    bootstrapUrl.hash = clean.toString() ? '?' + clean : '';
    try { history.replaceState(null, '', bootstrapUrl); } catch { /* sandboxed frame */ }
  }
  bootstrapUrl.search = '';
  bootstrapUrl.hash = '';
  // Scope persistence to the worker route, including both documented aliases.
  // localStorage is origin-bound; an embedded frame may deny or partition it.
  const path = bootstrapUrl.pathname.replace(/\\/index\\.html$/, '').replace(/\\/+$/, '');
  const scopePath = path.replace(/^\\/worker-route\\//, '/nodeget/worker-route/');
  const storageKey = 'nodeget-lg:session:' + scopePath;
  const inboundKey = (id) => 'nodeget-lg:peer-inbound:' + scopePath + ':' + id;
  const secureRemember = bootstrapUrl.protocol === 'https:';
  if (!secureRemember) {
    $('remember').checked = false; $('remember').disabled = true;
    $('rememberHelp').textContent = 'HTTP 连接不保存登录会话。使用 HTTPS 后即可记住登录。';
  }
  function validSession(value) {
    return value && typeof value.sessionToken === 'string' &&
      /^[\\x21-\\x7e]{1,256}$/.test(value.sessionToken) &&
      Number.isFinite(value.expiresAt) && value.expiresAt > Date.now();
  }
  // Delete only the session this tab actually owns. A stale tab may have
  // received a 401 while another tab has already saved a fresh session.
  function forgetSession(token) {
    if (!token) return;
    try {
      const current = JSON.parse(localStorage.getItem(storageKey) || 'null');
      if (current?.sessionToken === token) localStorage.removeItem(storageKey);
    } catch { /* unavailable or invalid in another frame */ }
  }
  function forgetRaw(raw) {
    try {
      if (raw !== null && localStorage.getItem(storageKey) === raw) localStorage.removeItem(storageKey);
    } catch { /* unavailable in some frames */ }
  }
  function restoreSession() {
    let raw = null;
    try {
      raw = localStorage.getItem(storageKey);
      if (!raw) return;
      if (!secureRemember || raw.length > 1024) { forgetRaw(raw); return; }
      const saved = JSON.parse(raw);
      if (validSession(saved)) session = {sessionToken:saved.sessionToken,expiresAt:saved.expiresAt};
      else forgetRaw(raw);
    } catch { forgetRaw(raw); }
  }
  function rememberSession(remember) {
    if (!secureRemember || !remember) return;
    if (!session) {
      rememberMessage = '当前主控未配置可持续的登录会话。刷新或关闭页面后需要重新输入口令。';
      return;
    }
    try { localStorage.setItem(storageKey, JSON.stringify(session)); }
    catch { rememberMessage = '浏览器不允许保存会话。本页仍可使用，刷新或重新打开可能需要解锁。'; }
  }
  function clearSession(discardStored = true) {
    const owned = session?.sessionToken;
    session = null; passcode = ''; rememberMessage = '';
    clearTimeout(expiryTimer); expiryTimer = null;
    if (discardStored) forgetSession(owned);
    $('pass').value = '';
  }
  const sessionHeaders = () => session ? { 'X-LG-Session': session.sessionToken } : passcode ? { 'X-LG-Passcode': passcode } : {};
  async function api(endpoint, data, signal, loginPasscode) {
    const url = new URL(bootstrapUrl);
    url.searchParams.set('api', endpoint);
    const headers = endpoint === 'login' ? { 'X-LG-Passcode': loginPasscode } : sessionHeaders();
    if (data !== undefined) headers['Content-Type'] = 'application/json';
    const response = await fetch(url, {
      method: data === undefined ? 'GET' : 'POST',
      // Header authentication works even when all third-party cookies are blocked.
      headers, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', redirect: 'error',
      body: data === undefined ? undefined : JSON.stringify(data), signal,
    });
    let payload;
    try { payload = await response.json(); } catch (e) { if (signal?.aborted) throw e; throw new Error('主控没有返回 JSON（HTTP ' + response.status + '）。请检查 Worker 路由。'); }
    if (!response.ok || payload.error) {
      const error = new Error(typeof payload.error === 'string' ? payload.error : '请求未完成（HTTP ' + response.status + '）。');
      error.status = response.status;
      throw error;
    }
    return payload;
  }
  function status(text = '', error = false, running = false) {
    const node = $('status');
    node.className = 'status' + (error ? ' error' : running ? ' run' : text ? ' ok' : '');
    node.textContent = text;
    node.hidden = !text;
  }
  const enabled = () => initialized && $('nodes').value && !active && !peerJob && $('peerEditor').hidden &&
    (!protectedMode || !peerModes.has(mode) || !$('peerNode').value || Boolean(peerResult));
  function refreshButtons() {
    $('run').disabled = !enabled();
    $('stop').hidden = !active;
  }
  function idleState() {
    const idle = el('div', undefined, 'idle');
    const mark = el('span', '—', 'idle-mark');
    idle.append(mark, el('b', 'READY / STANDBY'), el('p', '选择目标并开始诊断，结果会在此处实时展开。'), el('small', '延迟 · 丢包 · 路由 · DNS', 'idle-hint'));
    return idle;
  }
  function runningState() {
    const box = el('div', undefined, 'running');
    const skeleton = el('div', undefined, 'loading-skeleton');
    skeleton.append(el('span'), el('span'), el('span'));
    box.append(skeleton, el('b', 'RUNNING / STREAMING'), el('p', '正在从所选节点测量，结果会逐步回填。'));
    return box;
  }
  function setReportHead(title, sub) {
    $('resultTitle').textContent = title;
    $('resultSub').textContent = sub;
  }
  function resetResults() {
    report = null; $('copybar').hidden = true; $('copyFallback').hidden = true;
    $('reportText').value = ''; status();
    setReportHead('诊断报告', '尚无测量结果');
    $('output').replaceChildren(idleState());
  }
  function stopRun(message) {
    if (!active) return;
    const job = active; active = null; clearTimeout(job.timer); job.controller.abort();
    refreshButtons();
    if (message) status(message);
  }
  function updateNode() {
    stopRun(); resetPeer(); drawPeerNodes(); resetResults();
    const selected = nodes.find((x) => x.id === $('nodes').value);
    $('nodeName').textContent = selected?.name || '节点';
    if ($('nodeSummary')) $('nodeSummary').textContent = selected ? nodeRegion(selected).label + ' · ' + nodes.length + ' 个在线节点' : '在线节点同步中';
    for (const button of $('nodeGroups')?.querySelectorAll('[data-node-id]') || []) {
      const active = button.dataset.nodeId === $('nodes').value;
      button.setAttribute('aria-pressed', String(active));
      button.classList.toggle('selected', active);
    }
    refreshButtons();
  }
  function drawNodeGroups() {
    const box = $('nodeGroups');
    if (!box) return;
    box.replaceChildren();
    const sorted = [...nodes].sort(nodeSort);
    const groups = new Map();
    for (const group of [...regionGroups, { key: 'OTHER', label: '其他地区', short: '—' }]) groups.set(group.key, []);
    for (const node of sorted) groups.get(nodeRegion(node).key)?.push(node);
    for (const group of [...regionGroups, { key: 'OTHER', label: '其他地区', short: '—' }]) {
      const items = groups.get(group.key) || [];
      if (!items.length) continue;
      const section = el('section', undefined, 'node-group');
      section.dataset.region = group.key;
      const head = el('div', undefined, 'node-group-head');
      head.append(el('span', group.label, 'node-group-label'), el('span', String(items.length), 'node-group-count'));
      const chips = el('div', undefined, 'node-chip-list');
      for (const node of items) {
        const button = el('button', undefined, 'node-chip');
        button.type = 'button'; button.dataset.nodeId = node.id; button.setAttribute('aria-pressed', String(node.id === $('nodes').value));
        const dot = el('span', undefined, 'node-chip-dot'); dot.setAttribute('aria-hidden', 'true');
        const copy = el('span', undefined, 'node-chip-copy');
        copy.append(el('strong', node.name, 'node-chip-name'), el('small', '在线 · NodeGet', 'node-chip-meta'));
        button.append(dot, copy);
        button.addEventListener('click', () => { $('nodes').value = node.id; updateNode(); });
        chips.append(button);
      }
      section.append(head, chips); box.append(section);
    }
    if (!sorted.length) box.append(el('div', '暂无在线探针', 'node-empty'));
    if ($('nodeSummary')) $('nodeSummary').textContent = sorted.length ? sorted.length + ' 个在线节点 · 自动同步' : '暂无在线节点';
  }
  // Never reveal protected content before bootstrap succeeds; this is also
  // enforced by hidden/inert in the original HTML, before JavaScript executes.
  let loadId = 0, authCtl = null;
  function showGate() {
    $('app').hidden = true; $('app').setAttribute('inert','');
    $('scope').hidden = true; $('logout').hidden = true; $('gate').hidden = false;
    initialized = false; stopRun(); cancelPeerLookup(); closePeerEditor(); refreshButtons();
  }
  function scrubApp() {
    protectedMode = false; inbound.clear(); volatileInbound.clear(); resetPeer(); drawPeerNodes();
    nodes = []; shortcuts = [];
    $('nodeName').textContent = '节点'; $('nodes').replaceChildren(new Option('请先解锁', ''));
    $('nodes').disabled = true; $('presets').replaceChildren();
    drawNodeGroups();
    $('target').value = ''; for (const key of Object.keys(drafts)) delete drafts[key];
    $('nodeNotice').hidden = true; $('nodeNoticeText').textContent = '';
    $('rememberNotice').hidden = true; $('rememberNotice').textContent = '';
    resetResults();
  }
  function gateMessage(message, retry = false) {
    $('bootNotice').hidden = !message; $('bootText').textContent = message || '';
    $('retry').hidden = !retry;
  }
  function lock(message = '', discardStored = true) {
    ++loadId; if (authCtl) authCtl.abort(); authCtl = null;
    showGate(); clearSession(discardStored); scrubApp();
    $('checking').hidden = true; $('access').hidden = false;
    $('access').querySelector('button').disabled = false;
    gateMessage(message); $('pass').focus();
  }
  function watchExpiry() {
    clearTimeout(expiryTimer);
    if (!session) return;
    const remaining = session.expiresAt - Date.now();
    if (remaining <= 0) { lock('登录会话已过期，请重新解锁。'); return; }
    expiryTimer = setTimeout(watchExpiry, Math.min(remaining, 2147483647));
  }
  async function load(login) {
    // Preserve unsaved settings only across this authorized page's successful
    // refresh. They are never populated into the locked DOM, and 401/public
    // mode (or an explicit new login) cannot restore these transient values.
    const ephemeral = !login && initialized && protectedMode ?
      [...volatileInbound].map(id=>[id,inbound.get(id)]).filter(([,value])=>value) : [];
    const id = ++loadId;
    if (authCtl) authCtl.abort();
    const ctl = new AbortController(); authCtl = ctl;
    showGate(); scrubApp(); gateMessage('');
    $('checking').hidden = false; $('access').hidden = true;
    $('checkingTitle').textContent = login ? '正在解锁面板' : '正在验证访问权限';
    $('checkingText').textContent = '稍候片刻，正在连接 NodeGet 主控。';
    $('retry').disabled = true; $('access').querySelector('button').disabled = true;
    const timer = setTimeout(() => ctl.abort(), 15000);
    let loggedIn = false;
    try {
      if (login) {
        const {code,remember} = login; // only the login request or explicit memory-only fallback uses the raw code
        const data = await api('login', {remember}, ctl.signal, code); login.code = '';
        if (id !== loadId) return;
        clearSession(!remember);
        if (validSession(data)) session = {sessionToken:data.sessionToken,expiresAt:data.expiresAt};
        else if (data.sessionToken === null && data.expiresAt === null) passcode = code;
        else throw new Error('主控未返回有效登录会话。');
        rememberSession(remember); loggedIn = true;
      }
      if (session && !validSession(session)) clearSession();
      const data = await api('bootstrap', undefined, ctl.signal);
      if (id !== loadId) return;
      if (!Array.isArray(data.nodes) || !Array.isArray(data.quickTargets) || typeof data.publicMode !== 'boolean')
        throw new Error('面板配置格式不正确，未加载节点。');
      if (data.publicMode) clearSession();
      protectedMode = !data.publicMode;
      nodes = data.nodes.filter((x) => x && typeof x.id === 'string' && typeof x.name === 'string').sort(nodeSort);
      restoreInbound();
      if (protectedMode) for (const [peer,value] of ephemeral) {
        if (nodes.some(n=>n.id===peer)) { inbound.set(peer,value); volatileInbound.add(peer); }
      }
      shortcuts = data.quickTargets.filter((x) => x && typeof x.target === 'string' && typeof x.label === 'string');
      $('nodes').replaceChildren(...nodes.map((x) => new Option(x.name, x.id)));
      if (nodes.some((x) => x.id === selectedNode)) $('nodes').value = selectedNode;
      if (!nodes.length) $('nodes').append(new Option('没有在线节点', ''));
      $('nodes').disabled = !nodes.length;
      drawNodeGroups();
      $('scope').textContent = data.publicMode ? '公开模式 · 仅限预设目标' : '口令模式 · 单目标诊断';
      $('nodeNotice').hidden = nodes.length > 0 && (!selectedNode || nodes.some((x) => x.id === selectedNode));
      $('nodeNoticeText').textContent = !nodes.length ? '当前没有可用的在线节点。' : '链接中的节点不在线，已选择可用节点。';
      $('rememberNotice').hidden = !rememberMessage;
      $('rememberNotice').textContent = rememberMessage;
      updateNode(); drawPresets();
      if (session && !validSession(session)) { lock('登录会话已过期，请重新解锁。'); return; }
      initialized = true; $('scope').hidden = false; $('logout').hidden = data.publicMode;
      $('gate').hidden = true; $('app').removeAttribute('inert'); $('app').hidden = false;
      refreshButtons(); refreshPeerControls(); watchExpiry();
      if (login) $('nodes').focus();
    } catch (e) {
      if (id !== loadId) return;
      if (e.status === 401) lock(login ? '口令未通过或会话已失效，请重新解锁。' : session || passcode ? '登录会话已失效，请重新解锁。' : '');
      else {
        const text = e.name === 'AbortError' ? '连接主控超时，请重试。' : e.message || '未能连接主控，请重试。';
        if (login && !loggedIn) {
          $('checking').hidden = true; $('access').hidden = false;
          gateMessage(text); $('pass').focus();
        } else {
          $('checkingTitle').textContent = '暂时无法加载面板';
          $('checkingText').textContent = '未完成访问验证。';
          gateMessage(text, true);
        }
      }
    } finally { clearTimeout(timer); if (id === loadId) { authCtl = null; $('access').querySelector('button').disabled = false; $('retry').disabled = false; } }
  }
  $('access').addEventListener('submit', (e) => {
    e.preventDefault();
    const code = $('pass').value, remember = $('remember').checked;
    $('pass').value = ''; load({code,remember});
  });
  $('retry').addEventListener('click', () => load());
  $('nodeRetry').addEventListener('click', () => load());
  $('logout').addEventListener('click', () => lock('已退出登录。'));
  // An explicit logout in another same-origin tab clears the remembered session
  // locally as well. If storage is unavailable, the current page can still work.
  window.addEventListener('storage', (event) => {
    if (event.key !== storageKey || event.newValue !== null || !session) return;
    try {
      const old = JSON.parse(event.oldValue || 'null');
      if (old?.sessionToken === session.sessionToken) lock('已退出登录。', false);
    } catch { /* unrelated or malformed value */ }
  });
  // Back/forward cache restores a DOM snapshot; hide it before it can be saved.
  window.addEventListener('pagehide', (event) => { if (event.persisted) showGate(); });
  window.addEventListener('pageshow', (event) => { if (event.persisted) load(); });
  $('nodes').addEventListener('change', updateNode);
  function presetFor(value) {
    if (mode === 'http') return value;
    let host = value, port = '';
    if (/^https?:\\/\\//i.test(value)) {
      try { const url = new URL(value); host = url.hostname; port = url.port || (url.protocol === 'http:' ? '80' : '443'); } catch { return ''; }
    } else if (/^\\[[\\da-f:.]+\\]:\\d+$/i.test(value) || /^[^:/]+:\\d+$/.test(value)) {
      const split = value.lastIndexOf(':'); host = value.slice(0, split); port = value.slice(split + 1);
    }
    if (mode === 'dns' && (host.includes(':') || /^\\d+(?:\\.\\d+){3}$/.test(host))) return '';
    if (mode !== 'tcp') return host.replace(/^\\[|\\]$/g, '');
    if (host.includes(':') && !host.startsWith('[')) host = '[' + host + ']';
    return host + ':' + (port || '443');
  }
  // Probe-to-probe testing never starts a diagnosis by itself. Only a
  // deliberate peer selection or the refresh button requests that peer's IP.
  const peerDefaultHint = '选择另一在线探针，查询其地址并填入目标。仍需手动开始诊断。';
  function peerStatus(text = '', error = false) {
    $('peerStatus').textContent = text; $('peerStatus').hidden = !text;
    $('peerStatus').className = 'peer-status' + (error ? ' error' : '');
  }
  function refreshPeerControls() {
    const allowed = protectedMode && peerModes.has(mode);
    const selected = $('peerNode').value, editing = !$('peerEditor').hidden, saving = peerJob?.kind === 'save';
    const ready = allowed && initialized && Boolean(selected);
    if (selected) peerModeArmed = true;
    $('peerPanel').hidden = !allowed;
    $('peerPick').hidden = !allowed || !peerModeArmed;
    $('modeManual').setAttribute('aria-pressed', String(!peerModeArmed));
    $('modePeer').setAttribute('aria-pressed', String(peerModeArmed));
    $('peerLookup').disabled = !ready || Boolean(peerJob) || editing;
    $('peerLookup').textContent = peerJob?.kind === 'lookup' ? '查询中…' : '刷新地址';
    $('peerSwap').disabled = $('peerLookup').disabled;
    $('peerSettings').disabled = !ready || saving;
    $('peerSettings').classList.toggle('configured',inbound.has(selected));
    $('peerSettings').setAttribute('aria-expanded',String(editing));
    $('peerSave').disabled = saving;
    $('peerRestore').disabled = saving || !inbound.has(selected);
    $('peerIn4').disabled = $('peerIn6').disabled = saving;
    $('peerEditor').setAttribute('aria-busy',String(saving));
    $('peerClearAll').disabled = $('peerConfirmClear').disabled = saving;
    for (const button of $('peerAddresses').children) button.disabled = editing || Boolean(peerJob);
    refreshButtons();
  }
  function editorStatus(text = '', error = false) {
    $('peerEditStatus').textContent = text; $('peerEditStatus').hidden = !text;
    $('peerEditStatus').className = 'peer-status' + (error ? ' error' : '');
  }
  function closePeerEditor() {
    $('peerEditor').hidden = true; $('peerEditorName').textContent = ''; $('peerClearConfirm').hidden = true;
    $('peerIn4').value = ''; $('peerIn6').value = ''; editorStatus();
  }
  function setPeerSource(source) {
    const labels = {custom:'浏览器入站设置', override:'服务端 PEER_TARGETS', ip:'自动获取'};
    const text = labels[source] || '';
    $('peerSource').textContent = text;
    $('peerSource').hidden = !text;
  }
  function normalizeInboundInput(value, family) {
    let next = String(value || '').trim();
    if (family === 'ipv6') {
      const bracketed = /^\\[([0-9a-f:.]+)\\]$/i.exec(next);
      if (bracketed) next = bracketed[1];
    }
    return next;
  }
  function cancelPeerLookup() {
    if (!peerJob) return;
    const job = peerJob; peerJob = null; clearTimeout(job.timer); job.controller.abort();
  }
  function clearPeerApplied() {
    // Don't erase unrelated manual text if the target has since been edited.
    if (peerApplied && $('target').value === peerApplied.value) $('target').value = '';
    peerApplied = null;
  }
  function resetPeer(keepSelection = false) {
    cancelPeerLookup(); closePeerEditor(); clearPeerApplied(); peerResult = null;
    if (!keepSelection) { $('peerNode').value = ''; peerModeArmed = false; }
    $('peerAddresses').replaceChildren(); $('peerAddresses').hidden = true;
    setPeerSource('');
    $('peerHint').textContent = peerDefaultHint; peerStatus();
    refreshPeerControls();
  }
  function drawPeerNodes(keep = false) {
    const source = $('nodes').value, selected = keep ? $('peerNode').value : '';
    const choices = protectedMode ? nodes.filter(n => n.id !== source) : [];
    $('peerNode').replaceChildren(new Option(choices.length ? '选择目标探针' : '没有其他在线探针', ''),
      ...choices.map(n => new Option(n.name + (inbound.has(n.id) ? ' · 自定义入站' : ''),n.id)));
    if (choices.some(n=>n.id===selected)) $('peerNode').value = selected;
    $('peerNode').disabled = !choices.length;
    refreshPeerControls();
  }
  function targetForPeer(address, previous = $('target').value) {
    const bracketed = address.includes(':') ? '[' + address + ']' : address;
    if (mode === 'tcp') {
      const match = /^(?:\\[[0-9a-f:.]+\\]|[^:\\/\\s]+):([0-9]{1,5})$/i.exec(previous.trim());
      const port = match && Number(match[1]) >= 1 && Number(match[1]) <= 65535 ? Number(match[1]) : 443;
      return bracketed + ':' + port;
    }
    if (mode === 'http') {
      const scheme = /^http:\\/\\//i.test(previous.trim()) ? 'http://' : 'https://';
      return scheme + bracketed + '/';
    }
    return address;
  }
  function setPeerFamily(family, previous, focus = false) {
    const address = peerResult?.[family];
    if (!address || !protectedMode || !peerModes.has(mode)) return;
    if (!peerApplied) drafts[mode] = $('target').value;
    const value = targetForPeer(address, previous);
    $('target').value = value; peerApplied = {family,address,value};
    for (const b of $('peerAddresses').children) b.setAttribute('aria-pressed',String(b.id === (family === 'ipv4' ? 'peerIpv4' : 'peerIpv6')));
    if (focus) $('target').focus();
  }
  function displayedPeerAddress(value, family) {
    if (typeof value !== 'string' || value.length > 45) return null;
    // The Worker is authoritative for address validity and public-only policy;
    // this check prevents a malformed response from being put in the target box.
    if (family === 'ipv4') {
      const parts = value.split('.');
      return parts.length === 4 && parts.every(p => /^(?:0|[1-9][0-9]{0,2})$/.test(p)&&Number(p)<256) ? value : null;
    }
    if (!/^[0-9a-f:.]+$/i.test(value) || !value.includes(':')) return null;
    try {
      const host = new URL('http://[' + value + ']').hostname;
      return host.slice(1,-1) || null;
    } catch { return null; }
  }
  function storedInbound(raw) {
    if (typeof raw !== 'string' || raw.length > 256) return null;
    try {
      const row = JSON.parse(raw);
      if (!row || typeof row !== 'object' || Array.isArray(row) || Object.keys(row).some(k=>k!=='ipv4'&&k!=='ipv6')) return null;
      const out = {};
      for (const family of ['ipv4','ipv6']) {
        if (!Object.hasOwn(row,family)) continue;
        const ip = displayedPeerAddress(normalizeInboundInput(row[family], family), family);
        if (!ip) return null;
        out[family] = ip;
      }
      return Object.keys(out).length ? out : null;
    } catch { return null; }
  }
  function restoreInbound() {
    inbound.clear(); volatileInbound.clear();
    if (!protectedMode || !secureRemember) return;
    // Inspect only currently authorized online nodes; never enumerate all
    // stored records or load preferences for hidden/offline probes.
    try {
      for (const n of nodes) {
        if (!peerUuid.test(n.id)) continue;
        const value = storedInbound(localStorage.getItem(inboundKey(n.id)));
        if (value) inbound.set(n.id,value);
      }
    } catch { /* an embedded page may deny browser storage */ }
  }
  function saveInbound(id,value) {
    inbound.set(id,value); volatileInbound.delete(id);
    if (secureRemember) {
      try { localStorage.setItem(inboundKey(id),JSON.stringify(value)); return true; }
      catch { /* keep a useful current-page preference */ }
    }
    volatileInbound.add(id); return false;
  }
  function clearInbound(id) {
    inbound.delete(id); volatileInbound.delete(id);
    if (!secureRemember) return true;
    try { localStorage.removeItem(inboundKey(id)); return true; } catch { return false; }
  }
  function verifiedInbound(data,requested) {
    if (!data || data.source !== 'custom') throw new Error('主控未确认自定义入站地址，未保存。');
    const result = {};
    for (const family of ['ipv4','ipv6']) {
      if (Object.hasOwn(requested,family)) {
        const ip = displayedPeerAddress(data[family],family);
        if (!ip || displayedPeerAddress(requested[family],family) !== ip)
          throw new Error('主控返回的地址与所填地址不一致，未使用。');
        result[family] = ip;
      } else if (data[family] !== null) throw new Error('主控返回了未配置的地址族，未使用。');
    }
    return result;
  }
  function showPeerAddresses(data, previous, preferred = 'ipv4') {
    const result = {ipv4:displayedPeerAddress(data.ipv4,'ipv4'), ipv6:displayedPeerAddress(data.ipv6,'ipv6')};
    if (!result.ipv4 && !result.ipv6) throw new Error('目标探针没有返回可用的公网地址。');
    peerResult = {...result,peer:$('peerNode').value,source:data.source};
    for (const family of ['ipv4','ipv6']) {
      const address = result[family]; if (!address) continue;
      const button = el('button',undefined,'secondary'); button.type = 'button';
      button.id = family === 'ipv4' ? 'peerIpv4' : 'peerIpv6';
      button.setAttribute('aria-pressed','false');
      button.append(el('span',family === 'ipv4' ? 'IPv4' : 'IPv6','peer-family'),el('span',address,'peer-address'));
      button.addEventListener('click',() => setPeerFamily(family, $('target').value, true)); $('peerAddresses').append(button);
    }
    $('peerAddresses').hidden = false;
    setPeerSource(data.source);
    $('peerHint').textContent = data.source === 'custom' ?
      '自定义入站 · ' + (volatileInbound.has($('peerNode').value) ? '仅当前页面有效。' : '仅此浏览器保存。') + '地址由你配置，未验证实际入站连通性。' :
      data.source === 'override' ? '管理员预设 · 端口连通性仍取决于目标服务与防火墙。' :
      '自动出口 · 探针自报公网出口地址，可能经 NAT，不一定可入站连接。';
    const chosen = preferred && result[preferred] ? preferred : result.ipv4 ? 'ipv4' : 'ipv6';
    const summary = result.ipv4 && result.ipv6 ? '已获得 IPv4 和 IPv6，可切换地址。' : '已获得可用公网地址。';
    peerStatus(preferred && chosen !== preferred ? '所选 ' + (preferred === 'ipv4' ? 'IPv4' : 'IPv6') + ' 不可用，已切换至 ' + (chosen === 'ipv4' ? 'IPv4' : 'IPv6') + '。' : summary);
    setPeerFamily(chosen,previous);
  }
  async function lookupPeer(previousTarget, preferFamily) {
    const source = $('nodes').value, peer = $('peerNode').value;
    if (!protectedMode || !initialized || !peerModes.has(mode) || !peer || source === peer ||
      !nodes.some(n => n.id === source) || !nodes.some(n => n.id === peer)) { resetPeer(); return; }
    const previous = typeof previousTarget === 'string' ? previousTarget : $('target').value;
    const preferred = preferFamily || (peerResult?.peer === peer ? peerApplied?.family : null);
    const override = inbound.get(peer);
    stopRun(); resetResults(); resetPeer(true);
    const job = {controller:new AbortController(),timer:null,source,peer,kind:'lookup'};
    peerJob = job; peerStatus(override ? '正在验证自定义入站地址…' : '正在查询目标探针地址…'); refreshPeerControls();
    job.timer = setTimeout(() => {
      if (peerJob !== job) return;
      cancelPeerLookup(); peerStatus('地址查询超时，请手动重试。',true); refreshPeerControls();
    },20000);
    try {
      const payload = override ? {node:source,peer,override} : {node:source,peer};
      const result = await api('peer',payload,job.controller.signal);
      if (peerJob !== job || source !== $('nodes').value || peer !== $('peerNode').value || !protectedMode) return;
      if (override) verifiedInbound(result,override);
      showPeerAddresses(result,previous,preferred);
    } catch(e) {
      if (peerJob !== job) return;
      if (e.status === 401) { lock('登录会话已失效，请重新解锁。'); return; }
      peerStatus(e.message || '未能查询目标地址。',true);
    } finally {
      clearTimeout(job.timer);
      if (peerJob === job) { peerJob = null; refreshPeerControls(); }
    }
  }
  $('modeManual').addEventListener('click',() => {
    if (!protectedMode || !peerModes.has(mode)) return;
    peerModeArmed = false; resetPeer();
  });
  $('modePeer').addEventListener('click',() => {
    if (!protectedMode || !initialized || !peerModes.has(mode)) return;
    peerModeArmed = true; refreshPeerControls(); $('peerNode').focus();
  });
  $('peerNode').addEventListener('change',() => {
    if (!$('peerNode').value) { peerModeArmed = true; resetPeer(true); } else lookupPeer();
  });
  $('peerLookup').addEventListener('click',() => { if (!peerJob) lookupPeer(); });
  $('peerSwap').addEventListener('click',() => {
    const source = $('nodes').value, peer = $('peerNode').value;
    if (!source || !peer || peerJob || source === peer || !protectedMode ||
      !nodes.some(n => n.id === source) || !nodes.some(n => n.id === peer)) return;
    const previous = $('target').value, family = peerApplied?.family;
    $('nodes').value = peer; updateNode();
    $('peerNode').value = source; lookupPeer(previous,family);
  });
  function editorPeer() {
    const peer = $('peerNode').value, source = $('nodes').value;
    return protectedMode && initialized && peerModes.has(mode) && peerUuid.test(peer) && peer !== source &&
      nodes.some(n=>n.id===source) && nodes.some(n=>n.id===peer) ? peer : '';
  }
  $('peerSettings').addEventListener('click',() => {
    const peer = editorPeer(); if (!peer || peerJob?.kind === 'save') return;
    if (!$('peerEditor').hidden) {
      closePeerEditor(); refreshPeerControls(); return;
    }
    if (peerJob) {
      cancelPeerLookup();
      peerStatus('已停止等待地址查询。可配置入站地址或手动刷新。');
    }
    const value = inbound.get(peer) || {};
    $('peerEditorName').textContent = nodes.find(n=>n.id===peer)?.name || '';
    $('peerIn4').value = value.ipv4 || ''; $('peerIn6').value = value.ipv6 || '';
    $('peerEditor').hidden = false;
    editorStatus(!secureRemember ? 'HTTP 页面仅在当前页面使用自定义地址。' :
      volatileInbound.has(peer) ? '浏览器未保存此设置；仅当前页面有效。' : '');
    refreshPeerControls(); $('peerIn4').focus();
  });
  $('peerCancel').addEventListener('click',() => {
    if (peerJob?.kind === 'save') cancelPeerLookup();
    closePeerEditor(); refreshPeerControls(); $('peerSettings').focus();
  });
  $('peerRestore').addEventListener('click',() => {
    const peer = editorPeer();
    if (!peer || peerJob || $('peerEditor').hidden || !inbound.has(peer)) return;
    const persisted = clearInbound(peer);
    resetPeer(true); drawPeerNodes(true);
    peerStatus(persisted ? '已恢复自动，点击刷新地址获取当前地址。' :
      '本页已恢复自动，但浏览器未允许删除已保存记录；重新打开可能恢复旧设置。', !persisted);
    $('peerLookup').focus();
  });
  $('peerClearAll').addEventListener('click',() => {
    if (!editorPeer() || peerJob || $('peerEditor').hidden) return;
    $('peerClearConfirm').hidden = false; $('peerConfirmClear').focus();
  });
  $('peerAbortClear').addEventListener('click',() => {
    $('peerClearConfirm').hidden = true; $('peerClearAll').focus();
  });
  $('peerConfirmClear').addEventListener('click',() => {
    if (!editorPeer() || peerJob || $('peerEditor').hidden || $('peerClearConfirm').hidden) return;
    inbound.clear(); volatileInbound.clear();
    let cleared = true;
    if (secureRemember) {
      // Only remove keys for this exact route scope; never inspect other app
      // values or try to enumerate protected node metadata.
      const prefix = 'nodeget-lg:peer-inbound:' + scopePath + ':';
      try {
        const keys = [];
        for (let i=0;i<localStorage.length;i++) {
          const key = localStorage.key(i);
          if (key?.startsWith(prefix) && peerUuid.test(key.slice(prefix.length))) keys.push(key);
        }
        keys.forEach(key=>localStorage.removeItem(key));
      } catch { cleared = false; }
    }
    resetPeer(true); drawPeerNodes(true);
    peerStatus(cleared ? '已清除本地入站设置，点击刷新地址获取当前地址。' :
      '当前页面的入站设置已清除；浏览器未允许清除全部保存记录。',!cleared);
    $('peerLookup').focus();
  });
  $('peerEditor').addEventListener('submit',async e => {
    e.preventDefault();
    const peer = editorPeer(); if (!peer || peerJob || $('peerEditor').hidden) return;
    const source = $('nodes').value, previous = $('target').value, preferred = peerApplied?.family || null;
    const override = {}, ipv4 = normalizeInboundInput($('peerIn4').value, 'ipv4'), ipv6 = normalizeInboundInput($('peerIn6').value, 'ipv6');
    if (ipv4) override.ipv4 = ipv4; if (ipv6) override.ipv6 = ipv6;
    if (!ipv4 && !ipv6) { editorStatus('至少填写一个公网 IP；如需删除设置，请使用恢复自动。',true); return; }
    stopRun(); resetResults();
    const job = {controller:new AbortController(),timer:null,source,peer,kind:'save'};
    peerJob = job; editorStatus('正在验证自定义地址…'); refreshPeerControls();
    job.timer = setTimeout(() => {
      if (peerJob !== job) return;
      cancelPeerLookup(); editorStatus('地址验证超时，未保存，请手动重试。',true); refreshPeerControls();
    },20000);
    try {
      const result = await api('peer',{node:source,peer,override},job.controller.signal);
      if (peerJob !== job || source !== $('nodes').value || peer !== editorPeer() || $('peerEditor').hidden) return;
      const verified = verifiedInbound(result,override);
      const persisted = saveInbound(peer,verified);
      peerResult = null; clearPeerApplied(); closePeerEditor();
      $('peerAddresses').replaceChildren(); $('peerAddresses').hidden = true;
      drawPeerNodes(true); showPeerAddresses(result,previous,preferred);
      const detail = $('peerStatus').textContent;
      peerStatus((persisted ? '已保存自定义入站地址。' : '已应用自定义入站地址，仅当前页面有效。') + detail);
      $('peerSettings').focus();
    } catch(e) {
      if (peerJob !== job) return;
      if (e.status === 401) { lock('登录会话已失效，请重新解锁。'); return; }
      editorStatus(e.message || '未能验证地址，未保存。',true);
    } finally {
      clearTimeout(job.timer); if (peerJob === job) { peerJob = null; refreshPeerControls(); }
    }
  });
  $('peerEditor').addEventListener('keydown',e => {
    if (e.key === 'Escape') { e.preventDefault(); $('peerCancel').click(); }
  });
  $('target').addEventListener('input',() => {
    // A user editing the target takes precedence over any asynchronous lookup.
    // If they only changed the selected peer's port/scheme, keep the association
    // so a source change will still clear that automatically selected address.
    if (peerApplied && !peerJob) {
      const value = $('target').value;
      let host = value.trim();
      if (mode === 'tcp') host = (/^(?:\\[([0-9a-f:.]+)\\]|([^:\\/\\s]+)):[0-9]{1,5}$/i.exec(host)?.slice(1).find(Boolean) || '');
      else if (mode === 'http') {
        try { host = new URL(host).hostname.replace(/^\\[|\\]$/g,''); } catch { host = ''; }
      }
      if (host.toLowerCase() === peerApplied.address.toLowerCase()) { peerApplied.value = value; return; }
    }
    peerApplied = null; resetPeer();
  });
  function drawPresets() {
    const box = $('presets'); box.replaceChildren();
    if (mode === 'carriers') return;
    for (const entry of shortcuts) {
      const value = presetFor(entry.target); if (!value) continue;
      const button = el('button', undefined, 'preset'); button.type = 'button'; button.title = value;
      button.setAttribute('aria-label', entry.label);
      button.append(el('span', entry.label, 'preset-name'), el('span', value, 'preset-value'));
      button.addEventListener('click', () => { peerApplied = null; resetPeer(); $('target').value = value; $('target').focus(); });
      box.append(button);
    }
    if (box.childElementCount) box.prepend(el('small', '快捷目标:'));
  }
  function choose(key, first = false) {
    if (mode === key && !first) return;
    const family = peerApplied?.family;
    if (!first && !peerApplied) drafts[mode] = $('target').value;
    if (!peerModes.has(key) || peerJob || !peerResult || !$('peerEditor').hidden) resetPeer();
    else peerApplied = null;
    stopRun(); mode = key;
    const [label, title, help, caption, placeholder, code] = views[key];
    $('modeCode').textContent = code;
    $('modeTitle').textContent = title; $('modeHelp').textContent = help;
    $('targetLabel').textContent = caption; $('target').placeholder = placeholder;
    $('targetbox').hidden = key === 'carriers'; $('target').required = key !== 'carriers';
    $('target').value = drafts[key] || ''; $('panel').setAttribute('aria-labelledby', 'tab-' + key);
    for (const button of $('tabs').children) {
      const selected = button.id === 'tab-' + key;
      button.setAttribute('aria-selected', String(selected)); button.tabIndex = selected ? 0 : -1;
    }
    drawPresets(); resetResults();
    if (family && peerResult && peerModes.has(mode)) setPeerFamily(family, $('target').value);
    refreshPeerControls();
  }
  Object.keys(views).forEach((key, index, list) => {
    const b = el('button', views[key][0], 'tab'); b.id = 'tab-' + key; b.type = 'button';
    b.setAttribute('role', 'tab'); b.setAttribute('aria-controls', 'panel');
    b.addEventListener('click', () => choose(key));
    b.addEventListener('keydown', (e) => {
      const destination = { ArrowLeft: (index + list.length - 1) % list.length, ArrowRight: (index + 1) % list.length, Home: 0, End: list.length - 1 }[e.key];
      if (destination === undefined) return; e.preventDefault(); choose(list[destination]); $('tab-' + list[destination]).focus();
    });
    $('tabs').append(b);
  });
  const val = (v) => (v === null || v === undefined || v === '' ? '—' : String(v));
  const num = (v, suffix = '') => typeof v === 'number' && Number.isFinite(v) ? Number(v.toFixed(2)) + suffix : '—';
  const ms = (v) => num(v, ' ms');
  const sourceNames = { 'curl':'curl', 'tcp_ping':'原生 TCP Ping', 'dns':'原生 DNS', 'ping':'原生 Ping', 'http_ping':'原生 HTTP Ping',
    'traceroute':'traceroute', 'nexttrace':'NextTrace', 'mtr':'MTR', 'dig':'dig', 'execute':'Agent 工具', 'ping + traceroute':'Ping + Traceroute' };
  const knownAsn = ['AS4809','AS9929','AS58807','AS4134','AS4837','AS9002'];
  const header = (x) => el('p', x, 'note');
  const latencyTier = (v) => !(typeof v === 'number' && Number.isFinite(v)) ? 'timeout' : v < 50 ? 'fast' : v < 150 ? 'medium' : 'slow';
  function addNotes(out, text) { if (text) { out.append(el('p', text, 'callout warn')); report.notes.push(String(text)); } }
  function metrics(out, pairs) {
    const box = el('div', undefined, 'metrics');
    for (const [k,v,tier] of pairs) {
      const item = el('div', undefined, 'metric' + (tier ? ' ' + tier : ''));
      const strong = el('strong');
      if (v instanceof Node) strong.append(v); else strong.textContent = val(v);
      item.append(el('small', k), strong); box.append(item);
    }
    out.append(box); report.metrics.push(...pairs.map(([k,v]) => [k, v instanceof Node ? v.textContent : val(v)]));
  }
  function recordTable(cols, rows) {
    report.tables.push({ cols, rows: rows.map((row) => row.map((v) => v instanceof Node ? v.textContent : val(v))) });
  }
  function table(out, cols, rows, cls = '') {
    const scroll = el('div', undefined, 'scroll'); scroll.tabIndex = 0; scroll.setAttribute('role', 'region'); scroll.setAttribute('aria-label', cols.join('、') + ' 数据表');
    const t = el('table', undefined, cls); const head = t.createTHead().insertRow();
    cols.forEach((v) => { const th = el('th', v); th.scope = 'col'; head.append(th); });
    const body = t.createTBody(), plain = [];
    rows.forEach((row) => {
      const tr = body.insertRow(), cells = [];
      if (cls === 'hops') tr.className = 'hop' + ((row[1] instanceof Node ? row[1].textContent : row[1]) === '*' ? ' timeout' : '');
      row.forEach((v) => { const cell = tr.insertCell(); if (v instanceof Node) cell.append(v); else cell.textContent = val(v); cells.push(cell.textContent); });
      plain.push(cells);
    });
    scroll.append(t); out.append(scroll); report.tables.push({cols, rows:plain});
  }
  function svgBar(pct, fillClass) {
    const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 100 6'); svg.setAttribute('preserveAspectRatio', 'none'); svg.setAttribute('aria-hidden', 'true');
    const track = document.createElementNS(ns, 'line'); track.setAttribute('class', 'rtt-track'); track.setAttribute('x1', '0'); track.setAttribute('x2', '100'); track.setAttribute('y1', '3'); track.setAttribute('y2', '3');
    svg.append(track);
    if (pct > 0) {
      const part = document.createElementNS(ns, 'rect'); part.setAttribute('class', 'rtt-fill ' + fillClass);
      part.setAttribute('x', '0'); part.setAttribute('y', '1'); part.setAttribute('height', '4'); part.setAttribute('width', String(Math.max(2, Math.min(100, pct))));
      svg.append(part);
    }
    return svg;
  }
  function rttCell(avg, detail, max) {
    const wrap = el('div', undefined, 'rtt');
    wrap.append(svgBar(Number.isFinite(avg) && max > 0 ? 100 * avg / max : 0, latencyTier(avg)));
    wrap.append(el('span', detail, 'rtt-val num ' + latencyTier(avg)));
    return wrap;
  }
  function waterfall(out, stages, total) {
    const summary = []; let offset = 0;
    for (const [label, duration, independent] of stages) {
      const row = el('div', undefined, 'stage');
      const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns,'svg');
      svg.setAttribute('viewBox','0 0 100 8'); svg.setAttribute('preserveAspectRatio','none'); svg.setAttribute('aria-hidden','true');
      const track = document.createElementNS(ns,'line'); track.setAttribute('x2','100'); track.setAttribute('y1','4'); track.setAttribute('y2','4'); svg.append(track);
      if (Number.isFinite(duration) && duration >= 0 && total > 0) {
        const start = independent ? 0 : offset;
        const part = document.createElementNS(ns,'rect'); part.setAttribute('x', String(Math.min(100, 100*start/total)));
        part.setAttribute('y','1'); part.setAttribute('height','6'); part.setAttribute('width',String(Math.max(0,Math.min(duration,total-start)*100/total)));
        svg.append(part); if (!independent) offset += duration;
      }
      row.append(el('span',label),svg,el('span',ms(duration))); out.append(row); summary.push([label,ms(duration)]);
    }
    report.tables.push({cols:['阶段','耗时'],rows:summary});
  }
  function sparkline(samples) {
    const wrap = el('div', undefined, 'spark');
    const finite = samples.filter((v) => typeof v === 'number' && Number.isFinite(v));
    const max = finite.length ? Math.max(...finite, 1) : 1;
    const bars = el('div', undefined, 'spark-bars');
    const axis = el('div', undefined, 'spark-axis');
    const ns = 'http://www.w3.org/2000/svg';
    samples.forEach((v, i) => {
      const miss = !(typeof v === 'number' && Number.isFinite(v));
      const col = el('div', undefined, 'spark-col');
      const svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('viewBox', '0 0 20 48'); svg.setAttribute('aria-hidden', 'true');
      const rect = document.createElementNS(ns, 'rect');
      const h = miss ? 4 : Math.max(6, 44 * v / max);
      rect.setAttribute('class', 'spark-fill ' + latencyTier(v));
      rect.setAttribute('x', '4'); rect.setAttribute('y', String(48 - h)); rect.setAttribute('width', '12'); rect.setAttribute('height', String(h));
      rect.setAttribute('rx', '2');
      svg.append(rect); col.append(svg); bars.append(col);
      axis.append(el('span', miss ? '×' : '#' + (i + 1), miss ? 'spark-miss' : ''));
    });
    wrap.append(bars, axis); return wrap;
  }
  function asnCell(hop) {
    if (!hop.asn) return val(hop.operator);
    const wrap = el('span'); const i = knownAsn.indexOf(hop.asn), label = hop.badge?.label;
    const badge = el('span', hop.asn, 'tag' + (i === -1 ? '' : ' c' + i));
    wrap.append(badge);
    const line = lineBadge(hop);
    if (line) wrap.append(document.createTextNode(' '), el('span', line, 'line-badge ' + lineTone(line)));
    if (label && label !== hop.asn) wrap.append(document.createTextNode(' '), el('span', label, 'tag' + (i === -1 ? '' : ' c' + i)));
    if (hop.operator && hop.operator !== label && hop.operator !== hop.asn && !(label && label.includes(hop.operator))) wrap.append(document.createTextNode(' ' + hop.operator));
    if (hop.location) wrap.append(el('span', hop.location, 'hop-loc'));
    return wrap;
  }
  function lineBadge(hop) {
    const asn = String(hop?.asn || '').toUpperCase();
    const text = String(hop?.badge?.label || '') + ' ' + String(hop?.operator || '');
    if (asn === 'AS4809' || /CN2/i.test(text)) return 'CN2 / AS4809';
    if (asn === 'AS9929' || /CUII/i.test(text)) return 'CUII 9929';
    if (asn === 'AS4134' || /163/i.test(text)) return '163 骨干';
    if (asn === 'AS4837' || /4837|169/i.test(text)) return '联通 4837';
    if (asn === 'AS58807' || asn === 'AS58453' || /CMI/i.test(text)) return 'CMI';
    if (asn === 'AS9808' || /CMIN2/i.test(text)) return 'CMIN2';
    if (asn === 'AS9002' || /RETN/i.test(text)) return 'RETN';
    if (/NTT/i.test(text)) return 'NTT';
    if (/PCCW/i.test(text)) return 'PCCW';
    if (/Arelion|Telia/i.test(text)) return 'Arelion';
    if (/GTT/i.test(text)) return 'GTT';
    return '';
  }
  function lineTone(label) {
    if (/CN2|CUII|163|4837|CMI|CMIN2/i.test(label)) return 'domestic';
    if (/RETN|NTT|PCCW|Arelion|GTT/i.test(label)) return 'transit';
    return 'neutral';
  }
  function traceTopology(out, hops) {
    const card = el('section', undefined, 'trace-topology-card');
    const head = el('div', undefined, 'trace-topology-head');
    head.append(el('div', undefined, 'trace-topology-title')); head.firstChild.append(el('span', '路由拓扑', 'section-kicker'), el('h3', '逐跳路径', 'trace-topology-heading'));
    head.append(el('span', 'RTT 分档 · 丢包标红', 'trace-topology-note'));
    const flow = el('div', undefined, 'trace-flow');
    hops.forEach((hop, index) => {
      if (index) {
        const link = el('span', undefined, 'trace-link ' + latencyTier(hop.avgMs));
        link.append(el('span', Number.isFinite(hop.avgMs) ? ms(hop.avgMs) : '—', 'trace-link-label'));
        flow.append(link);
      }
      const timeout = !hop.ip || !Number.isFinite(hop.avgMs);
      const node = el('article', undefined, 'trace-node' + (timeout ? ' loss' : ''));
      const nodeHead = el('div', undefined, 'trace-node-head');
      nodeHead.append(el('span', '#' + hop.ttl, 'trace-ttl'), el('span', timeout ? 'TIMEOUT' : latencyTier(hop.avgMs).toUpperCase(), 'trace-state ' + (timeout ? 'loss' : latencyTier(hop.avgMs))));
      const line = lineBadge(hop);
      const operator = hop.operator || hop.badge?.label || '未知网络';
      node.append(nodeHead, el('strong', hop.ip || '*', 'trace-ip'), el('span', line || operator, 'trace-operator'));
      if (hop.location) node.append(el('span', hop.location, 'trace-location'));
      flow.append(node);
    });
    card.append(head, flow); out.append(card);
  }
  function traceSummary(hops) {
    return hops.map((hop) => {
      const line = lineBadge(hop);
      return ['#' + hop.ttl, hop.ip || '*', hop.asn || '—', line || hop.operator || '—', Number.isFinite(hop.avgMs) ? ms(hop.avgMs) : 'TIMEOUT'].join('  ');
    }).join('\\n');
  }
  function traceRawSummary(out, hops) {
    const details = el('details', undefined, 'trace-raw');
    const summary = el('summary'); summary.append(el('span', '跳点文本输出'), el('span', '展开 / 复制', 'trace-raw-action'));
    const toolbar = el('div', undefined, 'trace-raw-toolbar');
    const copy = el('button', '复制摘要', 'secondary'); copy.type = 'button';
    const pre = el('pre', traceSummary(hops), 'trace-raw-text');
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(pre.textContent || ''); copy.textContent = '已复制'; setTimeout(() => { copy.textContent = '复制摘要'; }, 1400); }
      catch { copy.textContent = '请手动选择文本'; }
    });
    toolbar.append(el('span', '接口仅返回已解析跳点，以下内容为安全可复制摘要。', 'trace-raw-note'), copy);
    details.append(summary, toolbar, pre); out.append(details);
  }
  function hopList(out, hops) {
    const max = Math.max(1, ...hops.map((h) => Number.isFinite(h.avgMs) ? h.avgMs : 0));
    const rows = hops.map((h) => {
      const timeout = !h.ip;
      const ttl = el('span', '#' + h.ttl, 'ttl');
      const ip = el('span', h.ip || '*');
      const asn = asnCell(h);
      const detail = timeout ? '*' : (h.rtts?.length ? h.rtts.map(ms).join(' / ') : ms(h.avgMs));
      return [ttl, ip, asn, rttCell(timeout ? null : h.avgMs, detail, max)];
    });
    table(out, ['TTL', '跳点 IP', 'ASN / 归属', 'RTT'], rows, 'hops');
  }
  function carrierBoard(rows) {
    const groups = [
      ['电信', (label) => /电信/.test(label)],
      ['联通', (label) => /联通/.test(label)],
      ['移动', (label) => /移动/.test(label)],
    ];
    const used = new Set();
    const board = el('div', undefined, 'carriers');
    const paint = (title, items) => {
      const card = el('article', undefined, 'carrier');
      const head = el('div', undefined, 'carrier-head');
      head.append(el('h3', title), el('span', items.length + ' 项目标', 'badge'));
      card.append(head);
      const list = el('div', undefined, 'carrier-list');
      for (const r of items) {
        const row = el('div', undefined, 'carrier-row');
        row.append(el('div', r.label, 'carrier-city'));
        const stats = el('div', undefined, 'carrier-stats');
        const lossTier = r.lossPercent > 0 ? (r.lossPercent >= 50 ? 'bad' : 'warn') : '';
        stats.append(el('span', ms(r.avgMs), 'num ' + latencyTier(r.avgMs)), el('span', num(r.lossPercent, '%') + ' 丢包', 'num ' + lossTier));
        const path = el('div', undefined, 'path line-path');
        if (Array.isArray(r.asns) && r.asns.length) {
          r.asns.forEach((asn, index) => {
            if (index) path.append(document.createTextNode(' → '));
            path.append(el('span', lineBadge({asn}) || asn, 'line-badge ' + lineTone(lineBadge({asn}) || '')));
          });
        } else path.textContent = '未取得';
        row.append(stats, el('div', r.target, 'path'), path);
        if (r.notice) row.append(el('div', r.notice, 'note'));
        list.append(row);
      }
      card.append(list); board.append(card);
    };
    for (const [title, match] of groups) {
      const items = rows.filter((r) => match(String(r.label || '')));
      items.forEach((r) => used.add(r));
      if (items.length) paint(title, items);
    }
    const rest = rows.filter((r) => !used.has(r));
    if (rest.length) paint('其他', rest);
    recordTable(['城市 / 运营商','目标','平均延迟','丢包率','主干 ASN（按跳序）','备注'], rows.map((r) => [
      r.label, r.target, ms(r.avgMs), num(r.lossPercent, '%'), (r.asns || []).join(' → ') || '未取得', r.notice]));
    return board;
  }
  function httpStatusCell(code) {
    if (typeof code !== 'number') return val(code);
    const wrap = el('span');
    const tier = code >= 200 && code < 300 ? 'ok' : code >= 400 ? (code >= 500 ? 'bad' : 'warn') : 'warn';
    wrap.append(document.createTextNode(String(code) + ' '), el('span', code >= 200 && code < 300 ? '2xx' : code >= 500 ? '5xx' : code >= 400 ? '4xx' : 'HTTP', 'badge ' + tier));
    return wrap;
  }
  function render(result, context) {
    if (!result || result.mode !== context.mode) throw new Error('主控返回了不匹配的诊断结果。');
    const out = $('output'); out.replaceChildren();
    report = {name:views[result.mode][1], node:context.node, target:result.target || context.target || '预设三网目标',
      time:new Date().toISOString(), source:sourceNames[result.source] || val(result.source), notes:[],metrics:[],tables:[]};
    setReportHead('诊断报告 · ' + report.name + ' · ' + report.target, (result.ip ? '目标解析: ' + result.ip + ' · ' : '') + report.node + ' · ' + report.source);
    addNotes(out,result.notice);
    switch (result.mode) {
      case 'http': {
        if (result.source === 'tcp_ping') {
          metrics(out,[['TCP 握手',ms(result.tcpMs),latencyTier(result.tcpMs)],['HTTP 响应','未测量']]); break;
        }
        const code = result.status;
        const statusTier = typeof code === 'number' && code >= 200 && code < 300 ? 'ok' : typeof code === 'number' && code >= 500 ? 'bad' : 'warn';
        metrics(out,[['状态码', httpStatusCell(code), statusTier],['协议版本',val(result.version)],['解析 IP',val(result.ip)],
          ['首字节 TTFB',ms(result.ttfbMs),'lead'],['总耗时',ms(result.totalMs),latencyTier(result.totalMs)]]);
        if ([result.dnsMs,result.tcpMs,result.tlsMs,result.waitMs,result.transferMs].some(Number.isFinite)) {
          out.append(header('DNS 单独测量，不计入下方 HTTP 时间轴。TTFB 为累计耗时。'));
          waterfall(out,[['DNS 单测',result.dnsMs,true],['TCP',result.tcpMs],['TLS',result.tlsMs],['等首字节',result.waitMs],['响应传输',result.transferMs]],result.totalMs);
        }
        break;
      }
      case 'ping': {
        const lossTier = result.lossPct > 0 ? (result.lossPct >= 50 ? 'bad' : 'warn') : 'ok';
        metrics(out,[['平均',ms(result.avgMs),'lead'],['最小',ms(result.minMs),latencyTier(result.minMs)],['最大',ms(result.maxMs),latencyTier(result.maxMs)],['抖动',ms(result.jitterMs)],
          ['丢包',num(result.lossPct,'%'), lossTier],['回包 / 发包',num(result.received)+' / '+num(result.sent)]]);
        if (Array.isArray(result.samples) && result.samples.length) {
          out.append(sparkline(result.samples));
          table(out,['探测序号','响应','往返延迟'],result.samples.map((v,i)=>['#' + (i+1), v === null ? '无应答':'应答',ms(v)]));
        } else addNotes(out,'当前结果没有逐包数据。');
        break;
      }
      case 'trace': {
        const hops = Array.isArray(result.hops) ? result.hops : [];
        const reached = hops.filter((h) => h.ip).length;
        const last = hops.filter((h) => Number.isFinite(h.avgMs)).at(-1)?.avgMs;
        metrics(out,[['跳数', hops.length],['有效跳点', reached],['末跳延迟', ms(last), 'lead']]);
        if (!hops.length) addNotes(out,'本次路由没有返回跳点。');
        else { traceTopology(out, hops); hopList(out, hops); traceRawSummary(out, hops); }
        if (hops.some((h)=>h.asn === 'AS4809')) out.append(header('AS4809 表示经过 CN2，单个 ASN 不能证明该线路是 GIA。'));
        break;
      }
      case 'tcp':
        metrics(out,[['握手状态',result.connected === true ? '已连接' : result.connected === false ? '未连接' : '未报告', result.connected === true ? 'ok' : 'bad'],['握手延迟',ms(result.latencyMs),'lead']]); break;
      case 'dns': {
        const sources = Array.isArray(result.sources) ? result.sources : [];
        metrics(out,[['解析源数量',sources.length],['跨源一致性',result.consistent === true ? '一致' : result.consistent === false ? '有差异' : '不能比较', result.consistent === false ? 'warn' : 'ok']]);
        addNotes(out,result.note);
        const rows = [];
        for (const resolver of sources) {
          if (!Array.isArray(resolver.answers) || !resolver.answers.length) rows.push([resolver.resolver,resolver.status,'—','无记录','—']);
          else for (const a of resolver.answers) rows.push([resolver.resolver,resolver.status,a.type,a.value,num(a.ttl,' s')]);
        }
        if (rows.length) table(out,['解析源','状态','类型','解析结果','TTL'],rows);
        break;
      }
      case 'carriers': {
        const data = Array.isArray(result.rows) ? result.rows : [];
        const ok = data.filter((r) => Number.isFinite(r.avgMs)).length;
        const lowest = data.map((r) => r.avgMs).filter(Number.isFinite);
        metrics(out,[['完成目标', ok + ' / ' + data.length],['最低延迟', lowest.length ? ms(Math.min(...lowest)) : '—', 'lead']]);
        if (!data.length) addNotes(out,'未返回三网测量结果。');
        else out.append(carrierBoard(data));
        break;
      }
    }
    $('copybar').hidden = false; $('copyFallback').hidden = true; status('完成');
  }
  $('runForm').addEventListener('submit',async(e)=>{
    e.preventDefault(); if (!enabled()) return;
    const target = mode === 'carriers' ? '' : $('target').value.trim();
    if (mode !== 'carriers' && !target) { $('target').focus(); return; }
    const node = $('nodes').value, key = mode;
    resetResults(); $('output').replaceChildren(runningState()); status('测量中', false, true);
    setReportHead('诊断报告 · ' + views[key][1], '正在从所选节点测量');
    const job = {controller:new AbortController(),timer:null};
    job.timer = setTimeout(()=> { if (active === job) { stopRun(); status('等待诊断结果超时。节点上的任务可能仍在结束，请稍后重试。',true); } },180000);
    active = job; refreshButtons();
    try {
      const request = key === 'carriers' ? {node,mode:key} : {node,mode:key,target};
      const response = await api('run', request, job.controller.signal);
      if (active === job) render(response.result,{mode:key,target,node:nodes.find(n=>n.id===node)?.name || node});
    } catch (e) {
      if (active === job) {
        report = null; $('copybar').hidden = true; $('output').replaceChildren(idleState());
        if (e.status === 401) { lock('登录会话已失效，请重新解锁。'); return; }
        status(e.message || '未能完成诊断。',true);
      }
    } finally { clearTimeout(job.timer); if (active === job) { active = null; refreshButtons(); } }
  });
  $('stop').addEventListener('click',()=>stopRun('已停止等待。已下发的 Agent 任务不会被此操作撤销。'));
  function serialize(md) {
    const clean = (x) => String(x).replace(/[\\r\\n\\t]/g,' ');
    const escape = (x) => {
      const plain = clean(x); return md ? plain.replace(/[\\\\\`*_{}\\[\\]<>|!~]/g,(c)=>'\\\\'+c) : plain;
    };
    const lines = [(md ? '## ':'') + 'NodeGet Looking Glass · ' + escape(report.name),''];
    for (const [k,v] of [['节点',report.node],['目标',report.target],['来源',report.source],['时间 UTC',report.time],...report.metrics])
      lines.push((md ? '- ':'') + k + '：' + escape(v));
    for (const n of report.notes) lines.push('提示：'+escape(n));
    for (const {cols, rows} of report.tables) {
      lines.push('');
      if (md) {
        lines.push('| '+cols.map(escape).join(' | ')+' |','| '+cols.map(()=>'---').join(' | ')+' |');
        for (const row of rows) lines.push('| '+row.map(escape).join(' | ')+' |');
      } else {
        lines.push(cols.join('\\t')); for (const row of rows) lines.push(row.map(clean).join('\\t'));
      }
    }
    return lines.join('\\n');
  }
  $('copy').addEventListener('click',async()=>{
    if (!report) return;
    const snapshot = report, text = serialize($('format').value === 'md');
    try {
      if (!navigator.clipboard) throw new Error('no clipboard');
      await navigator.clipboard.writeText(text);
      if (snapshot === report) status('诊断报告已复制。');
    } catch {
      if (snapshot !== report) return;
      $('copyFallback').hidden = false; $('reportText').value = text; $('reportText').focus(); $('reportText').select();
      status('请复制下方已选中的报告。');
    }
  });
  choose('ping',true); restoreSession(); load();
})();
<\/script>
</body>
</html>
`;

// src/ui/favicon.ts
var FAVICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect x="1.5" y="1.5" width="29" height="29" rx="7" fill="#09090b" stroke="#27272a"/><path d="M7 17.5h4.2l2.6-6.4 3.6 12.2 2.8-7.4H25" fill="none" stroke="#fafafa" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';

// src/worker.ts
var limits = new Limits({ perMinute: 12, maxConcurrent: 4, leaseMs: 6e5 });
var common = { "cache-control": "no-store" };
var faviconHeaders = { "cache-control": "public, max-age=86400", "content-type": "image/svg+xml; charset=utf-8" };
function isFaviconPath(path) {
  return path.endsWith("/favicon.svg") || path.endsWith("/favicon.ico");
}
function json2(value, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { ...common, "content-type": "application/json; charset=utf-8" } });
}
function object(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new TargetError("请求必须是 JSON 对象。");
  return v;
}
async function body(req) {
  const type = (req.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (type !== "application/json") throw new SecurityError(415, "仅接受 application/json。");
  const limit = 4096, declared = req.headers.get("content-length");
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > limit)) throw new SecurityError(413, "请求正文过大。");
  const reader = req.body?.getReader();
  if (!reader) throw new TargetError("缺少请求正文。");
  const parts = [];
  let len = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      len += value.byteLength;
      if (len > limit) {
        await reader.cancel();
        throw new SecurityError(413, "请求正文过大。");
      }
      parts.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    bytes.set(p, off);
    off += p.byteLength;
  }
  try {
    return object(JSON.parse(new TextDecoder().decode(bytes)));
  } catch {
    throw new TargetError("无法解析 JSON 请求。");
  }
}
async function bootstrap(env) {
  const cfg = config(env), nodes = await new NodeGet(env).listNodes();
  return { nodes: nodes.map((n) => ({ id: n.id, name: n.name })), quickTargets: cfg.quickTargets, publicMode: cfg.publicMode };
}
async function onRoute(req, env, _ctx) {
  try {
    const url = new URL(req.url), api = url.searchParams.get("api"), method = req.method.toUpperCase();
    if ((method === "GET" || method === "HEAD") && isFaviconPath(url.pathname))
      return new Response(method === "HEAD" ? null : FAVICON_SVG, { headers: faviconHeaders });
    if (!api) {
      if (method !== "GET" && method !== "HEAD") return json2({ error: "仅支持 GET / HEAD。" }, 405);
      return new Response(method === "HEAD" ? null : renderPage(), { headers: { ...common, "content-type": "text/html; charset=utf-8" } });
    }
    if (api !== "bootstrap" && api !== "run" && api !== "login" && api !== "peer") return json2({ error: "接口不存在。" }, 404);
    const expected = api === "bootstrap" ? "GET" : "POST";
    if (method !== expected) return json2({ error: "请求方式错误。" }, 405);
    limits.charge(clientKey(req));
    if (api === "login") {
      const input2 = await body(req);
      if (Object.keys(input2).length !== 1 || typeof input2.remember !== "boolean") throw new TargetError("登录请求仅接受 remember 布尔值。");
      return json2(issueSession(req, env, _ctx, input2.remember));
    }
    assertAccess(req, env, _ctx);
    if (api === "bootstrap") return json2(await bootstrap(env));
    if (api === "peer") {
      if (!env.ACCESS_PASSCODE) throw new SecurityError(403, "公开模式不提供探针互测地址。");
      return json2(await resolvePeer(await body(req), env, new NodeGet(env), limits));
    }
    const input = await body(req);
    if (input.mode === "carriers") limits.charge(clientKey(req), Date.now(), 5);
    return json2({ result: await diagnose(input, env, new NodeGet(env), limits) });
  } catch (e) {
    const { error, status } = publicError(e);
    return json2({ error }, status);
  }
}
async function onCall(params, env, _ctx) {
  try {
    limits.charge("shared");
    if (env.ACCESS_PASSCODE) throw new SecurityError(403, "口令模式请使用 Worker HTTP 路由，不要在 RPC 参数中填写口令。");
    const p = object(params);
    if (Object.keys(p).some((k) => !["action", "input"].includes(k))) throw new TargetError("未知参数。");
    if (p.action === "bootstrap") return await bootstrap(env);
    if (p.action === "run") {
      const input = object(p.input);
      if (input.mode === "carriers") limits.charge("shared", Date.now(), 5);
      return { result: await diagnose(input, env, new NodeGet(env), limits) };
    }
    throw new TargetError("action 必须为 bootstrap 或 run。");
  } catch (e) {
    return publicError(e);
  }
}
var worker_default = { onRoute, onCall };
export {
  worker_default as default
};
/*! Bundled license information:

@noble/hashes/esm/utils.js:
  (*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) *)
*/
