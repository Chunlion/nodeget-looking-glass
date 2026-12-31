(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const el = (name, value, cls) => {
    const node = document.createElement(name);
    if (value !== undefined) node.textContent = String(value);
    if (cls) node.className = cls;
    return node;
  };
  const regionGroups = [
    { key: 'HK', label: '香港', short: 'HK', match: /香港|香港|hong[\s-]*kong|\bhk\b/i },
    { key: 'JP', label: '日本', short: 'JP', match: /日本|东京|東京|japan|tokyo|\bjp\b/i },
    { key: 'US', label: '美国', short: 'US', match: /美国|美國|纽约|紐約|洛杉矶|洛杉磯|united states|new york|los angeles|\bus\b|\busa\b/i },
    { key: 'EU', label: '欧洲', short: 'EU', match: /德国|德國|西班牙|芬兰|芬蘭|法国|法國|荷兰|荷蘭|英国|瑞典|欧洲|歐洲|germany|spain|finland|france|netherlands|sweden|europe|frankfurt|madrid|helsinki|stockholm|\bde\b|\bes\b|\bfi\b|\bse\b/i },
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
  const fragment = new URLSearchParams(bootstrapUrl.hash.replace(/^#\??/, ''));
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
  const path = bootstrapUrl.pathname.replace(/\/index\.html$/, '').replace(/\/+$/, '');
  const scopePath = path.replace(/^\/worker-route\//, '/nodeget/worker-route/');
  const storageKey = 'nodeget-lg:session:' + scopePath;
  const inboundKey = (id) => 'nodeget-lg:peer-inbound:' + scopePath + ':' + id;
  const secureRemember = bootstrapUrl.protocol === 'https:';
  if (!secureRemember) {
    $('remember').checked = false; $('remember').disabled = true;
    $('rememberHelp').textContent = 'HTTP 连接不保存登录会话。使用 HTTPS 后即可记住登录。';
  }
  function validSession(value) {
    return value && typeof value.sessionToken === 'string' &&
      /^[\x21-\x7e]{1,256}$/.test(value.sessionToken) &&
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
    if (/^https?:\/\//i.test(value)) {
      try { const url = new URL(value); host = url.hostname; port = url.port || (url.protocol === 'http:' ? '80' : '443'); } catch { return ''; }
    } else if (/^\[[\da-f:.]+\]:\d+$/i.test(value) || /^[^:/]+:\d+$/.test(value)) {
      const split = value.lastIndexOf(':'); host = value.slice(0, split); port = value.slice(split + 1);
    }
    if (mode === 'dns' && (host.includes(':') || /^\d+(?:\.\d+){3}$/.test(host))) return '';
    if (mode !== 'tcp') return host.replace(/^\[|\]$/g, '');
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
      const bracketed = /^\[([0-9a-f:.]+)\]$/i.exec(next);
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
      const match = /^(?:\[[0-9a-f:.]+\]|[^:\/\s]+):([0-9]{1,5})$/i.exec(previous.trim());
      const port = match && Number(match[1]) >= 1 && Number(match[1]) <= 65535 ? Number(match[1]) : 443;
      return bracketed + ':' + port;
    }
    if (mode === 'http') {
      const scheme = /^http:\/\//i.test(previous.trim()) ? 'http://' : 'https://';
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
      if (mode === 'tcp') host = (/^(?:\[([0-9a-f:.]+)\]|([^:\/\s]+)):[0-9]{1,5}$/i.exec(host)?.slice(1).find(Boolean) || '');
      else if (mode === 'http') {
        try { host = new URL(host).hostname.replace(/^\[|\]$/g,''); } catch { host = ''; }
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
    }).join('\n');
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
    const clean = (x) => String(x).replace(/[\r\n\t]/g,' ');
    const escape = (x) => {
      const plain = clean(x); return md ? plain.replace(/[\\`*_{}\[\]<>|!~]/g,(c)=>'\\'+c) : plain;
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
        lines.push(cols.join('\t')); for (const row of rows) lines.push(row.map(clean).join('\t'));
      }
    }
    return lines.join('\n');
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
