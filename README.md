# NodeGet Looking Glass

原生集成 NodeGet 的实时网络诊断面板。复用现有 `nodeget-agent`，一个 JS Worker 同时提供前端页面和诊断 API，无需额外部署 Looking Glass Agent 或静态站点。

![HTTP/TLS 诊断面板，合成演示数据](docs/screenshots/desktop-http.webp)

[手机端路由追踪预览（合成数据）](docs/screenshots/mobile-route.webp)

本次控制台视觉升级记录见 [变更记录](docs/CHANGELOG.md)。

## 功能

| 诊断 | 实现 | 降级行为 |
| --- | --- | --- |
| HTTP / TLS | 探针 DNS 查询 + 固定公网地址的 curl HEAD 阶段测速、HTTP 状态和瀑布图 | 无 `execute` 或 curl 时只做原生 TCP 连接测试，明确标注未测试 HTTP/TLS |
| Ping | 多次 NodeGet 原生 `ping`，统计收发、丢包、最小/平均/最大延迟和抖动 | 无需 `allow_execute` |
| Traceroute | NextTrace JSON、MTR JSON、traceroute 数字输出，逐跳 RTT / ASN / 运营商 / 地理位置 | 工具不可用或输出不兼容时依次降级；未知 ASN 或地点保留为空 |
| TCP | NodeGet 原生 `tcp_ping`，单目标 `host:port` | 无需 `allow_execute` |
| DNS | 固定五个公共解析器查询 A/AAAA、比较答案和 TTL | 改用原生 `dns`，TTL 显示未知 |
| 三网连测 | 深圳、上海、北京的电信 / 联通 / 移动参考 IP，有限并发 Ping 和路径摘要 | 无执行权限时仍展示 Ping，路径不可用时明示 |

启用口令后，可直接选择另一台在线探针作为 HTTP、Ping、Traceroute 或 TCP 的目标，并切换 IPv4/IPv6、交换检测方向，无需手输地址。

## 构建

需要 Node.js 22.18+。

```bash
npm ci --ignore-scripts
npm run check
```

输出 `dist/worker.js`。按 [NodeGet Worker 代码规范](https://nodeget.com/guide/js-worker/coding-guide)，使用 esbuild 输出不压缩的 ES2022 ESM 单文件，内嵌 HTML、CSS、JS；无需运行时 import。会话签名使用锁定版本的 MIT 许可 @noble/hashes（许可证保留于 Worker 文件中）。`check` 包括 TypeScript、单元 / 集成测试和真实 QuickJS WASM 模块加载检查。

## 部署到 NodeGet

1. 在 Dashboard 创建专用细粒度 Token。参考 [token-template.json](docs/token-template.json)，它是官方 `token_creation.token_limit` 数组；将示例 UUID 替换为你授权的探针 UUID，并为各节点增加相同范围的权限。仅需要原生功能时删除最后一个 `execute` 授权块。不要使用 SuperToken。
2. 在 JS Worker 管理中创建 `nodeget-looking-glass`，粘贴 `dist/worker.js` 全文，设置 HTTP 路由名 `looking-glass`。将最大运行时间设为至少 120 秒（`max_run_time` 为毫秒，即 `120000`），反向代理也需要允许足够的响应时间；建议将 Worker 不活跃清理时间设为至少 10 分钟。
3. 在 Worker `env` 中保存 Token、允许的 Agent UUID 和其他配置。Token 不要填入页面、公开 URL 或 Extension 的 fragment。示例中的值均为占位：

```json
{
  "NODEGET_TOKEN": "YOUR_DEDICATED_TOKEN",
  "NODEGET_AGENT_UUIDS": "00000000-0000-0000-0000-000000000001",
  "ACCESS_PASSCODE": "REPLACE_WITH_A_LONG_RANDOM_PASSCODE"
}
```

4. 直接访问 `https://your-nodeget.example/nodeget/worker-route/looking-glass/`。在 Dashboard 的 Extension 管理中创建「快捷 Extension」，输入名称并选择刚创建的 Worker。NodeGet 0.6.0 Dashboard 的快捷入口为 `@index.html`，实际 iframe URL 为 `/worker-route/looking-glass/index.html#?token=nothing&node=<AGENT_UUID>&theme=dark`。页面仅读取节点和主题，丢弃 fragment Token。反向代理须同时放行旧 `/worker-route/` 和新 `/nodeget/worker-route/` 前缀，并保留原始路径；无需上传额外静态资源。

例如在现有的 Caddy HTTPS 站点中增加以下规则（将上游地址改为实际 NodeGet Server）：

```caddyfile
@lookingGlass path /worker-route/looking-glass /worker-route/looking-glass/* /nodeget/worker-route/looking-glass /nodeget/worker-route/looking-glass/*
log_skip @lookingGlass
handle @lookingGlass {
    header {
        Content-Security-Policy "frame-ancestors 'self'"
        X-Content-Type-Options nosniff
        Referrer-Policy no-referrer
    }
    reverse_proxy 127.0.0.1:8080
}
```

若启用 Caddy access log，上述 `log_skip` 避免记录诊断请求中的口令及会话凭证；其他代理同样需删除或脱敏 `X-LG-Passcode`、`X-LG-Session`，不得记录请求头或启用泄露凭证的调试日志。

同源 Dashboard 可直接嵌入；不同源时，在上面的 `frame-ancestors` 中追加实际 Dashboard origin（例如 `https://dashboard.example`），不要使用通配来源。NodeGet 0.6.0 不会转发 Worker 的 CSP 响应头，面板已内置 hash CSP meta；禁止其他站点嵌入必须由反向代理配置，meta 无法限制 frame ancestors。

## 配置

| `env` | 默认 / 说明 |
| --- | --- |
| `NODEGET_TOKEN` | 必填，专用 Token；仅 Worker 内部使用 |
| `NODEGET_AGENT_UUIDS` | 强烈建议配置，获授权的 UUID，以逗号分隔或 JSON 数组字符串。多个 UUID 需分别匹配 Token scopes；省略时自动发现需额外全局 `monitoring_uuid: list` 权限，仍建议按探针授权 |
| `ONLINE_WINDOW_MS` | `90000`，按最近动态上报估计在线；任务通道实际连接由 NodeGet 判定 |
| `ACCESS_PASSCODE` | 不设置时为公开模式，仅支持管理员预设目标与端口；设置后要求认证，可诊断严格校验的单个公网目标。通过 HTTPS 使用强随机口令 |
| `SESSION_TTL_DAYS` | 记住登录的有效期，默认 `7` 天，可设置 `1`–`30` 天（固定期限，刷新不延长）。不记住时会话仅保存在当前页面，最多 8 小时 |
| `SESSION_SECRET` | 可选独立签名密钥，使用 `openssl rand -hex 32` 生成。默认利用 NodeGet 原生高熵 Token 派生签名密钥；若使用用户名密码或非原生格式 Token，不设置此项则只能在当前页面使用口令 |
| `PEER_TARGETS` | 可选 JSON 字符串，按探针 UUID 指定公网入站地址，格式见下方。仅口令模式可用，优先使用配置地址 |
| `QUICK_TARGETS` | JSON 字符串数组，格式 `[{"label":"Cloudflare","target":"1.1.1.1"}]`；默认 Cloudflare、OpenAI、Netflix、安徽联通、深圳联通、深圳移动 |
| `CARRIER_TARGETS` | 同上格式；默认九个深圳/上海/北京三网参考地址，可按运营权和用途替换 |
| `PUBLIC_TCP_PORTS` | `80,443`；公开 HTTP 也使用此端口限制，且只允许根路径 |
| `ASN_ENRICHMENT` | 默认关闭；设为 `ripe`，允许 Worker 将少量缺 ASN 的公网跳点发送给 RIPEstat 补查询（每次路由最多 12 个公网 IP、6 个未知 ASN 查询）。未查询到的值保留未知 |

### 记住登录

页面加载时先验证会话，再展示认证状态。启用口令时，登录接口通过 `X-LG-Passcode` 验证一次并返回有固定过期时间的 HMAC-SHA256 签名会话，后续请求由 Worker 验证 `X-LG-Session`。勾选「记住登录」时只保存该会话及有效期到浏览器的 localStorage；原始口令、NodeGet Token 和签名密钥不会持久化到浏览器。不勾选、浏览器阻止本地存储或未配置有效签名密钥时，认证仅在当前页面有效。公开面板不需要登录。

退出清除本机相应会话；此为无状态 bearer 凭证，若已被复制，仅在过期或管理员修改口令、NodeGet Token、签名密钥、Worker 名称或会话期限后整体失效。它不是 HttpOnly Cookie，同源脚本能够读取浏览器存储；记住登录仅在 HTTPS 页面有效；HTTP 页面只支持临时会话。共享设备不要勾选记住登录，建议用独立 HTTPS 域名并只允许可信 Dashboard 嵌入，不记录凭证头或登录响应体。

### 探针之间互测

先选发起诊断的探针，再切换到「探针互测」并选择另一台在线且已授权的探针。查询返回公网地址后，可切换 IPv4/IPv6 或交换源与目标；仍需点击「开始诊断」才会发起网络测试。HTTP、Ping、Traceroute、TCP 支持此入口；DNS 和三网预设不受影响。公开模式不显示该功能，也不会返回探针地址。

目标地址优先级为：本浏览器自定义入站地址 → Worker 管理员配置地址 → 原生 IP 查询。

- **在面板自定义入站**：选择目标探针后，打开「入站地址」设置，填写实际可作为诊断目标的公网 IPv4 或 IPv6（至少一项），保存后可直接使用；无需修改 Worker env、Agent 配置或 Token 权限。地址按目标探针 UUID 保存，不会和未填写的出口地址自动混用。Worker 会再次校验地址与当前两端探针的授权、在线状态；保存地址不会发起原生出口 IP 查询或诊断。点击「恢复自动」可清除该探针的自定义地址，再点「刷新地址」恢复下列管理员配置/自动查询行为。互换检测方向时尽量保持所选 IPv4/IPv6；对方没有对应地址族时会提示，并切换到另一个可用地址。

  自定义地址只存于当前浏览器的该 Worker 路由（HTTPS 下保存到 localStorage，禁止本地存储或 HTTP 时仅本页有效），不写入 NodeGet 服务端，不同步其他浏览器。仅在口令模式下调用接口时传送所选目标的自定义地址。输入框会去掉首尾空白和 IPv6 方括号，Worker 仍只接受对应地址族的公网字面量。同源脚本可读取该浏览器的本地存储；共享设备可在设置中确认「清除设置」，清除本 Worker 的已保存设置（含离线探针），不影响其他 Worker 或登录会话。退出登录会隐藏面板和当前地址，但不会删除此前保存的自定义设置。

- **自动获取**：复用 NodeGet 0.6.0 原生 `ip` Task，选择目标时才下发一次，不在加载页面时批量查询。为要作为目标的探针增加 Token 最小权限：

  ```json
  {
    "scopes": [{"agent_uuid": "00000000-0000-0000-0000-000000000001"}],
    "permissions": [{"task": {"create": "ip"}}, {"task": {"read": "ip"}}]
  }
  ```

  将示例 UUID 替换为授权目标，并把该权限块添加到原 Token 的 `token_limit`，无需全局授权。在对应 Agent 的非空 `allow_task_type` 列表中追加 `"ip"`（保留其他任务）；若使用旧布尔开关则设置 `allow_ip = true`。原生任务通过 Agent 配置的 Cloudflare/ipinfo 查询其公网**出口**地址；NAT、代理或端口映射可能使出口地址不可入站，不能据此保证对方可达。

- **管理员固定地址**：在 Worker env 配置 `PEER_TARGETS`（JSON 字符串，仅接受字面公网 IPv4/IPv6，至少一个有效地址）。下例里的 UUID 和地址是待替换的格式占位符：

  ```json
  {
    "PEER_TARGETS": "{\"00000000-0000-0000-0000-000000000001\":{\"ipv4\":\"REPLACE_WITH_PUBLIC_IPV4\",\"ipv6\":\"REPLACE_WITH_PUBLIC_IPV6\"}}"
  }
  ```

  可以只写 `ipv4` 或 `ipv6`。该节点使用配置地址，无需额外 `ip` 权限或查询第三方；尤其适合需要指定实际公网入站地址的 NAT 节点。目标仍必须是当前可见、在线且授权的另一探针，不能借配置绕过校验。

预设仅用于低频、获授权的网络诊断，不代表这些 IP 的地域和服务持续不变，也不保证响应 ICMP。启用公开面板前请确认目标与节点均适合对外探测。默认地址及来源见 [参考目标](docs/targets.md)。

### 可选探针工具

原生 Ping、TCP 和 DNS 仅依赖现有 Agent。仅在你控制且适合诊断的探针上安装 `curl`、`dig`（Debian/Ubuntu 为 `dnsutils`）、`mtr`、`traceroute`；NextTrace 建议使用其 [官方项目安装说明](https://github.com/nxtrace/NTrace-core)，确认安装版本支持 JSON 与禁止地图上传选项；调用时禁用 TraceMap 发布，NextTrace 自身的地理/ASN 数据提供方仍可能接收必要查询。NextTrace 使用 `--json -M --no-rdns --language cn --queries 1 --max-hops 30 --timeout 1000 <公网IP>`；若工具缺失、明确执行失败或输出格式不兼容，则回退至 MTR 或 traceroute。拒绝权限、节点离线、队列已满、RPC 失败或超时不会触发重复下发；截断输出不自动重试。

在 Agent 的对应 Server 配置中，**非空 `allow_task_type` 列表优先于所有单项 `allow_*` 开关**。建议直接将所需项目加入已有白名单：

```toml
allow_task_type = ["ping", "tcp_ping", "dns", "execute"]
```

若希望继续使用旧开关，先清空该列表（`allow_task_type = []`），再设置 `allow_icmp_ping = true`、`allow_tcp_ping = true`、`allow_dns = true`、`allow_execute = true`。仅允许 `tcp_ping` 时，TCP 与 HTTP 的 TCP 降级可用；Ping、DNS、Traceroute 及完整三网连测仍不具备权限。执行类诊断还需要专用 Token 授权创建和读取 `execute`；省略其创建权限可按原生功能降级，不会将路由追踪重复下发。启用执行前确认 Agent 权限、网络隔离和专用 Token 范围。

## 安全和指标边界

- 目标白名单语法、IPv4/IPv6 公网地址过滤、A/AAAA 全量检查和固定 IP 连接；不接受用户命令、地址范围、任意 DNS 服务器、URL 凭证或跟随重定向。curl 使用结构化 `cmd + args`，禁用环境代理和默认配置，保留原始 Host/SNI。
- NodeGet 原生 `http_ping` 的 URL 接口无法固定连接地址，也无法禁止重定向。当前上游实现会跟随重定向，因此不用于安全降级；无 curl 时只展示 TCP 连通和握手延迟，不编造 HTTP 阶段。
- 独立 DNS 查询耗时与 curl 的连接阶段分开；TTFB / curl 总耗时不含前置 DNS 查询，无法取得的值显示未知。原生 ping 返回单个 RTT，丢包率由多个独立任务的明确探测结果计算；任务队列/服务故障不当作线路丢包。DNS 答案不同可能是 CDN、地域策略或 TTL 的正常差异，不能据此断定污染；ASN 不能单独证明精品线路。
- 每个 Worker runtime 默认每个 TCP 对端每分钟 12 个请求额度（一次三网连测计 6），最多 4 个在途 Agent Task、全 runtime 每分钟最多 90 次任务下发（含互测地址查询）、单次诊断最多 64 个 Task；超时未确认结束的任务保留至本次下发后 10 分钟（参考 Agent 外层任务超时），不会保证取消已经发出的任务；地址查询超时也不自动重复下发。NodeGet 注入的 `NG-Connecting-IP` 是 TCP 对端，反向代理在本机时，该地址通常是 127.0.0.1，所有访客共用一个桶；不信任任意 XFF。runtime 清理、更新、重启和多主控不共享内存计数；公网生产部署应另加可信入口限流、请求超时与出站网络隔离，限制真实探针权限。
- NodeGet 0.6.0 仅允许 Worker 的八种响应头：`content-type`、`content-length`、`cache-control`、`last-modified`、`etag` 和三种 `access-control-allow-*`（origin、methods、headers）；不转发 `Set-Cookie`、CSP、`X-Content-Type-Options` 或 `Retry-After`。因此使用 JSON 响应签发的 Header 会话而非 Cookie；CSP 的脚本和样式 hash 由构建写入 HTML meta。
- 不在 HTML、客户端 JS 或错误详情输出 NodeGet Token、Task Token 或 Agent 私有配置。只提供固定诊断 API，不提供通用 RPC/执行接口；保护模式下禁用 `onCall`（NodeGet 可能记录 RPC 参数，避免将口令存入日志），公开模式可用 `onCall({action:"bootstrap"}, env, ctx)` 或 `onCall({action:"run",input:{node,mode,target}}, env, ctx)`，限制和 HTTP 入口相同。第三方 ASN 补全默认关闭。

## 浏览器冒烟测试

可选：先 `npm run build`，再 `python -m pip install playwright`、`playwright install chromium`、`python tests/ui.browser.py`。测试拦截面板请求并使用合成 RPC 数据，不会连接真实节点；Google Fonts 样式与字体文件按页面 CSP 放行。

## 接口依据

- [Worker 架构](https://nodeget.com/guide/js-worker/architecture)、[运行时注入](https://nodeget.com/api/js_worker/injected)、[HTTP 路由](https://nodeget.com/api/js_worker/route)、[Extension](https://nodeget.com/guide/advanced/extension)
- [Task 类型](https://nodeget.com/api/task/)、[Task CRUD](https://nodeget.com/api/task/crud)、[Agent UUID](https://nodeget.com/api/agent_uuid/crud)、[Monitoring](https://nodeget.com/api/monitoring/query)、[KV](https://nodeget.com/api/kv/crud)、[Token](https://nodeget.com/api/token/)
- 实现核对上游 [NodeGet Server/Agent 0.6.0（e6df6bd）](https://github.com/NodeSeekDev/NodeGet/tree/e6df6bd873e0cd6d458f86293bdbd6d18788192a)；[路由及响应头过滤源码](https://github.com/NodeSeekDev/NodeGet/blob/e6df6bd873e0cd6d458f86293bdbd6d18788192a/server/src/subcommands/serve.rs#L663-L678)；[Agent 权限判断](https://github.com/NodeSeekDev/NodeGet/blob/e6df6bd873e0cd6d458f86293bdbd6d18788192a/agent/src/tasks/mod.rs#L146-L175)；[快捷 Extension 对应前端源码](https://github.com/NodeSeekDev/NodeGet-board/blob/1814ad0db327c89b4637d69e67f9eca899cffb06/src/composables/useExtensions.ts#L680-L753)。本仓库测试使用模拟 RPC、固定输出样本和 QuickJS WASM，不代表已通过真实 NodeGet 服务、真实 Agent 或所有操作系统的联调。

MIT
