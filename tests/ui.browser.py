"""After npm run build, optional actual-browser smoke: python -m pip install playwright; playwright install chromium; python tests/ui.browser.py.
No Agent, Token, or external network needed. All HTTP is fulfilled by fixtures.
"""
import ipaddress
import json
import subprocess
import os
import re
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

from playwright.sync_api import Error as PlaywrightError, sync_playwright

# Exercise the exact HTML and CSP returned by the standalone Worker, not a
# separately assembled imitation. Only subsequent /bootstrap and /run use fixtures.
ROOT = Path(__file__).resolve().parents[1]
load = """
import worker from './dist/worker.js';
const responses = [];
const allowed = new Set(['content-type','content-length','cache-control','last-modified','etag','access-control-allow-origin','access-control-allow-methods','access-control-allow-headers']);
for (const path of ['/nodeget/worker-route/looking-glass/', '/worker-route/looking-glass/index.html']) {
  const r = await worker.onRoute(new Request('https://panel.test'+path), {}, {});
  if (r.status !== 200) throw Error('missing Worker entry');
  const headers = Object.fromEntries([...r.headers].filter(([name])=>allowed.has(name.toLowerCase())));
  if (headers['content-security-policy'] || headers['set-cookie']) throw Error('0.6.0 would strip these headers');
  responses.push([await r.text(), headers]);
}
console.log(JSON.stringify(responses));
"""
(DEFAULT_HTML, DEFAULT_HEADERS), (BOARD_HTML, BOARD_HEADERS) = json.loads(subprocess.check_output(
    ["node", "--input-type=module", "-e", load], cwd=ROOT, text=True))
ORG = "https://panel.test"
BOARD = "https://board.test"
PATH = "/nodeget/worker-route/looking-glass/"
LEGACY = "/worker-route/looking-glass/index.html"
FRAGMENT = "#?token=nothing&theme=light&node=two"
TRICK = "<img src=x onerror=alert(1)>"
SAMPLES = {
    "http": {"source": "curl", "status": 200, "version": "2", "ip": "192.0.2.1",
             "dnsMs": 5, "tcpMs": 10, "tlsMs": 20, "waitMs": 30, "transferMs": 5, "ttfbMs": 65, "totalMs": 70},
    "ping": {"source": "ping", "samples": [10, None, 12], "sent": 3, "received": 2, "lossPct": 33.33,
             "minMs": 10, "avgMs": 11, "maxMs": 12, "jitterMs": None},
    "trace": {"source": "nexttrace", "hops": [{"ttl": 1, "ip": "192.0.2.1", "asn": "AS4809", "operator": TRICK,
                                               "location": "上海", "rtts": [22.2], "badge": {"label": "CN2"}}]},
    "tcp": {"source": "tcp_ping", "connected": True, "latencyMs": 12},
    "dns": {"source": "dig", "consistent": False, "note": "解析结果有差异，不等于污染。",
            "sources": [{"resolver": "1.1.1.1", "answers": [{"type": "A", "value": "192.0.2.2", "ttl": 60}], "status": "NOERROR"},
                        {"resolver": "9.9.9.9", "answers": [], "status": "TIMEOUT"}]},
    "carriers": {"source": "ping", "rows": [{"label": "深圳电信", "target": "192.0.2.1", "avgMs": 10, "lossPercent": 0, "asns": ["AS4809"]}]},
}
BOOT = {"nodes": [{"id": "one", "name": "北京"}, {"id": "two", "name": "上海"}],
        "quickTargets": [{"label": "测试域名", "target": "example.com"}, {"label": "纯 IP", "target": "192.0.2.1"}],
        "publicMode": True}


def test(page, iframe=False):
    seen, errors = [], []
    signed_session = session_response(remember=False)
    session_token = signed_session['sessionToken']
    flags = {"locked": iframe, "fail": False, "empty": False, "fallback": False}
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda msg: errors.append(msg.text) if "violates the following" in msg.text else None)

    def serve(route):
        req = route.request
        uri = urlsplit(req.url)
        if uri.hostname in ("fonts.googleapis.com", "fonts.gstatic.com"):
            return route.fulfill(content_type="text/css", body="")
        assert uri.hostname in ("panel.test", "board.test"), req.url
        assert "token=nothing" not in repr([req.url, req.headers, req.post_data])
        if uri.path == "/dashboard":
            return route.fulfill(content_type="text/html", body='<meta name="viewport" content="width=device-width,initial-scale=1"><style>body{margin:0}iframe{display:block;width:100%;height:100vh;border:0}</style><iframe sandbox="allow-scripts allow-same-origin allow-forms allow-popups" src="' + ORG + LEGACY + FRAGMENT + '"></iframe>')
        assert uri.hostname == "panel.test" and uri.path == (LEGACY if iframe else PATH), req.url
        api = parse_qs(uri.query).get("api", [""])[0]
        if not api:
            return route.fulfill(content_type="text/html;charset=utf-8", headers=BOARD_HEADERS if iframe else DEFAULT_HEADERS, body=BOARD_HTML if iframe else DEFAULT_HTML)
        assert "cookie" not in req.all_headers(), "API requests must never depend on cookies"
        if api == "login":
            assert flags["locked"] and req.method == "POST"
            assert req.headers.get("x-lg-passcode") == "fixture-only"
            assert req.post_data_json == {"remember": False}
            return route.fulfill(json=signed_session)
        assert not req.headers.get("x-lg-passcode"), "Raw passcode must not be used after login"
        if flags["locked"] and req.headers.get("x-lg-session") != session_token:
            return route.fulfill(status=401, json={"error": "请输入口令。"})
        if api == "bootstrap":
            return route.fulfill(json={**BOOT, "nodes": [] if flags["empty"] else BOOT["nodes"], "publicMode": not flags["locked"]})
        assert api == "run" and req.method == "POST"
        body = req.post_data_json
        assert set(body) == ({"node", "mode"} if body["mode"] == "carriers" else {"node", "mode", "target"}), body
        assert body["node"] in ["one", "two"]
        seen.append(body)
        if flags["fail"]:
            return route.fulfill(status=429, json={"error": "并发任务已满。"})
        if flags["fallback"] and body["mode"] == "http":
            return route.fulfill(json={"result": {**body, "source": "tcp_ping", "tcpMs": 16,
                                     "notice": "未开启 execute，仅测试 TCP。"}})
        return route.fulfill(json={"result": {**SAMPLES[body["mode"]], **body}})

    page.route("**/*", serve)
    target = ORG + PATH + FRAGMENT.replace("theme=light", "theme=dark")
    if iframe:
        page.context.add_cookies([{"name":"lg_cookie_test", "value":"should-not-be-sent", "domain":"panel.test",
                                   "path":"/", "sameSite":"None", "secure":True}])
    page.goto((BOARD + "/dashboard") if iframe else target)
    ui = page.frame_locator("iframe") if iframe else page
    if iframe:
        ui.locator("#access").wait_for(state="visible")
        ui.locator("#pass").fill("fixture-only")
        ui.locator("#remember").set_checked(False)
        ui.get_by_role("button", name="解锁面板").click()
    ui.locator("#run:enabled").wait_for()
    assert ui.locator("#nodes").input_value() == "two"
    assert ui.locator("html").get_attribute("data-theme") == ("light" if iframe else "dark")
    assert "token=" not in ui.locator("body").evaluate("() => location.hash")
    assert ui.locator("body").evaluate("() => document.documentElement.scrollWidth <= innerWidth")
    assert ui.locator("#scope").inner_text().startswith("口令模式" if iframe else "公开模式")
    for key in ["http", "ping", "trace", "tcp", "dns", "carriers"]:
        ui.locator("#tab-" + key).click()
        if key != "carriers":
            ui.get_by_role("button", name="测试域名", exact=True).click()
            assert ui.locator("#target").input_value() == ("example.com:443" if key == "tcp" else "example.com")
        ui.locator("#run").click()
        ui.locator("#copybar").wait_for(state="visible")
        assert seen[-1]["mode"] == key
        out = ui.locator("#output")
        wanted = {"http": "65 ms", "ping": "无应答", "trace": "AS4809", "tcp": "已连接", "dns": "TIMEOUT", "carriers": "深圳电信"}[key]
        assert wanted in out.inner_text(), out.inner_text()
        if key == "http":
            assert out.locator(".stage svg").count() == 5
        if key == "trace":
            assert out.locator("img").count() == 0 and TRICK in out.inner_text()
            assert out.locator(".hop").count() >= 1
            if iframe:
                assert ui.locator("body").evaluate("() => document.documentElement.scrollWidth <= innerWidth")
        assert ui.locator("body").evaluate("() => document.documentElement.scrollWidth <= innerWidth")
    # Denied clipboard inside a frame/http doesn't silently discard the report.
    ui.locator("body").evaluate("() => Object.defineProperty(navigator,'clipboard',{value:undefined,configurable:true})")
    ui.locator("#copy").click()
    assert "| 城市 / 运营商 |" in ui.locator("#reportText").input_value()
    ui.locator("#format").select_option("text")
    ui.locator("#copy").click()
    assert "城市 / 运营商\t目标" in ui.locator("#reportText").input_value()
    ui.locator("#tab-carriers").focus()
    ui.locator("#tab-carriers").press("Home")
    assert ui.locator("#tab-ping").get_attribute("aria-selected") == "true"
    ui.locator("#themeToggle").click()
    assert ui.locator("html").get_attribute("data-theme") in ("light", "dark")
    ui.locator("#nodes").select_option("one")
    assert "北京" in ui.locator("#heading").inner_text()
    flags["fail"] = True
    ui.locator("#target").fill("invalid.invalid")
    ui.locator("#run").click()
    ui.locator("#status.error").wait_for()
    assert "并发任务已满" in ui.locator("#status").inner_text()
    flags["fail"] = False
    flags["fallback"] = True
    ui.locator("#tab-http").click()
    ui.locator("#target").fill("example.com")
    ui.locator("#run").click()
    ui.locator("#copybar").wait_for(state="visible")
    assert "未测量" in ui.locator("#output").inner_text() and not ui.locator(".stage").count()
    # Abort waiting without promising the already-dispatched operation was cancelled.
    ui.locator("body").evaluate("""() => { const original = window.fetch; window.fetch = (url, opts) => {
        if (String(url).includes('?api=run')) return new Promise((_, reject) => {
          opts.signal.addEventListener('abort', () => reject(new DOMException('aborted','AbortError')));
        });
        return original(url, opts);
      }; }""")
    ui.locator("#run").click()
    ui.locator("#stop").click()
    assert "不会被此操作撤销" in ui.locator("#status").inner_text()
    assert ui.locator("#run").is_enabled()
    if not iframe:
        flags["empty"] = True
        page.reload()
        ui.locator("#nodeNotice").wait_for(state="visible")
        assert "没有可用" in ui.locator("#nodeNotice").inner_text()
        assert ui.locator("#run").is_disabled()
    assert not errors, errors
    assert len(seen) == 8

PASSPHRASE = "browser-fixture-passphrase-only"

def session_response(remember=True):
    """Match the opaque, versioned response shape, without pretending to verify server HMAC."""
    issued = int(time.time() * 1000)
    expiry = issued + (7 * 86400 if remember else 8 * 3600) * 1000
    token = f"v1.{issued}.{expiry}." + uuid.uuid4().hex + uuid.uuid4().hex
    return {"sessionToken": token, "expiresAt": expiry}


def assert_gate(page):
    assert page.locator("#gate").is_visible()
    assert not page.locator("#app").is_visible()
    assert not page.locator("#run").is_visible()
    assert not page.evaluate("window.__lgVisibleBeforeAuth === true"), "Dashboard painted before validation"


def assert_open(page):
    page.locator("#app").wait_for(state="visible")
    assert not page.locator("#gate").is_visible()
    assert page.locator("#run").is_enabled()
    assert not page.evaluate("window.__lgVisibleBeforeAuth === true"), "Dashboard painted before validation"


def enter_passcode(page, remember=True, passphrase=PASSPHRASE):
    page.locator("#access").wait_for(state="visible")
    page.locator("#pass").fill(passphrase)
    page.locator("#remember").set_checked(remember)
    page.get_by_role("button", name="解锁面板").click()


def saved_sessions(page):
    data = page.evaluate("""() => Object.entries(localStorage)
      .filter(([k]) => k.startsWith('nodeget-lg:session:')).map(([k, v]) => [k, JSON.parse(v)])""")
    raw = page.evaluate("() => JSON.stringify([Object.entries(localStorage),Object.entries(sessionStorage)])")
    assert PASSPHRASE not in raw, "Plaintext passcode must never be persisted"
    return data


class AuthFixture:
    """The real Worker serves the page; this finite fake service controls auth and delayed API responses."""
    def __init__(self, context, *, protected=True, signed=True, paths=(PATH, LEGACY)):
        self.protected = protected
        self.paths = paths
        self.signed = signed
        self.passphrase = PASSPHRASE
        self.sessions = {}
        self.log = []
        self.pending = []
        self.held = set()
        self.fail_bootstrap = None
        # Starting before the parser or page JS, observe every frame and app DOM mutation.
        # Only a successfully validated bootstrap may open the gate.
        context.add_init_script("""(() => {
          window.__lgValidated = false;
          window.__lgVisibleBeforeAuth = false;
          function inspect() {
            const app = document.getElementById('app');
            if (!window.__lgValidated && app && app.getClientRects().length &&
                getComputedStyle(app).visibility !== 'hidden')
              window.__lgVisibleBeforeAuth = true;
          }
          new MutationObserver(inspect).observe(document, {subtree:true,childList:true,attributes:true});
          function frame() { inspect(); requestAnimationFrame(frame); }
          requestAnimationFrame(frame);
        })()""")
        context.route("**/*", self.serve)

    def serve(self, route):
        uri = urlsplit(route.request.url)
        if uri.hostname in ("fonts.googleapis.com", "fonts.gstatic.com"):
            return route.fulfill(content_type="text/css", body="")
        assert uri.hostname == "panel.test" and uri.path in self.paths, route.request.url
        api = parse_qs(uri.query).get("api", [""])[0]
        if not api:
            return route.fulfill(headers=DEFAULT_HEADERS, body=BOARD_HTML if uri.path == LEGACY else DEFAULT_HTML)
        req = route.request
        headers = req.all_headers()
        assert "cookie" not in headers, "Credential cookies are intentionally unsupported"
        assert all(secret not in req.url for secret in [self.passphrase, *self.sessions])
        assert all(secret not in (req.post_data or "") for secret in [self.passphrase, *self.sessions])
        self.log.append((api, headers.get("x-lg-session"), headers.get("x-lg-passcode")))
        if api in self.held:
            self.pending.append((api, route))
        else:
            self.respond(api, route)

    def respond(self, api, route):
        req = route.request
        headers = req.all_headers()
        if api == "login":
            assert req.method == "POST"
            assert set(req.post_data_json) == {"remember"} and isinstance(req.post_data_json["remember"], bool)
            if urlsplit(req.url).scheme == "http":
                assert req.post_data_json == {"remember": False}, "HTTP never requests persistent login"
            if headers.get("x-lg-passcode") != self.passphrase:
                return route.fulfill(status=401, json={"error": "访问口令无效。"})
            if not self.signed:
                return route.fulfill(json={"sessionToken": None, "expiresAt": None})
            result = session_response(req.post_data_json["remember"])
            self.sessions[result["sessionToken"]] = result["expiresAt"]
            return route.fulfill(json=result)
        token = headers.get("x-lg-session")
        if self.signed:
            assert not headers.get("x-lg-passcode"), "Passcode must only be sent to login when a session exists"
            authorized = token in self.sessions and self.sessions[token] > time.time() * 1000
        else:
            assert not token, "No fabricated session token when signing unavailable"
            authorized = headers.get("x-lg-passcode") == self.passphrase
        if self.protected and not authorized:
            return route.fulfill(status=401, json={"error": "会话已过期。"})
        if api == "bootstrap":
            if self.fail_bootstrap:
                return route.fulfill(status=self.fail_bootstrap, json={"error": "主控暂时无法访问。"})
            req.frame.evaluate("window.__lgValidated = true")
            return route.fulfill(json={**BOOT, "publicMode": not self.protected})
        assert api == "run" and req.method == "POST"
        body = req.post_data_json
        return route.fulfill(json={"result": {**SAMPLES[body["mode"]], **body}})

    def wait_pending(self, page, endpoint):
        deadline = time.monotonic() + 5
        while not any(api == endpoint for api, _ in self.pending):
            assert time.monotonic() < deadline, ("Expected pending request", endpoint, self.log)
            page.wait_for_timeout(20)
        assert_gate(page)
        # Allow at least one paint while the original request is deliberately unfinished.
        page.wait_for_timeout(100)
        assert_gate(page)

    def release(self, endpoint):
        self.held.discard(endpoint)
        pairs, self.pending = self.pending, []
        for api, route in pairs:
            if api == endpoint:
                self.respond(api, route)
            else:
                self.pending.append((api, route))


def auth_flow(browser):
    context = browser.new_context()
    fixture = AuthFixture(context)
    page = context.new_page()
    fixture.held.add("bootstrap")
    page.goto(ORG+PATH, wait_until="domcontentloaded")
    fixture.wait_pending(page, "bootstrap")
    assert not page.locator("#access").is_visible(), "No login flash while the initial auth check is pending"
    fixture.release("bootstrap")
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    enter_passcode(page, passphrase="incorrect")
    page.locator("#access button[type=submit]:enabled").wait_for(state="visible")
    assert_gate(page)
    # A successful login itself must not reveal the dashboard: bootstrap is authoritative.
    fixture.held.add("login")
    fixture.held.add("bootstrap")
    enter_passcode(page)
    fixture.wait_pending(page, "login")
    fixture.release("login")
    fixture.wait_pending(page, "bootstrap")
    fixture.release("bootstrap")
    assert_open(page)
    saved = saved_sessions(page)
    assert len(saved) == 1, saved
    key, stored = saved[0]
    assert set(stored) == {"sessionToken", "expiresAt"}
    assert stored["sessionToken"] in fixture.sessions and stored["expiresAt"] > time.time() * 1000
    assert page.locator("#pass").input_value() == ""
    logins = sum(x[0] == "login" for x in fixture.log)

    # Same origin refresh and a distinct page must wait on remembered authentication.
    fixture.held.add("bootstrap")
    page.reload(wait_until="domcontentloaded")
    fixture.wait_pending(page, "bootstrap")
    assert not page.locator("#access").is_visible()
    fixture.release("bootstrap")
    assert_open(page)
    fresh = context.new_page()
    fixture.held.add("bootstrap")
    fresh.goto(ORG+LEGACY, wait_until="domcontentloaded")
    fixture.wait_pending(fresh, "bootstrap")
    assert not fresh.locator("#access").is_visible()
    fixture.release("bootstrap")
    assert_open(fresh)
    assert sum(x[0] == "login" for x in fixture.log) == logins
    assert fixture.log[-1][1] == stored["sessionToken"]

    # Do not discard a valid stored session just because the controller is temporarily down.
    fixture.fail_bootstrap = 503
    fresh.reload(wait_until="domcontentloaded")
    fresh.locator("#bootNotice").wait_for(state="visible")
    assert_gate(fresh)
    assert saved_sessions(fresh)[0][1] == stored
    fixture.fail_bootstrap = None
    fresh.locator("#retry").click()
    assert_open(fresh)

    # Changing the passcode invalidates the remembered session even with a future local expiry.
    fixture.passphrase = PASSPHRASE + "-replacement"
    fixture.sessions.clear()
    fresh.reload(wait_until="domcontentloaded")
    fresh.locator("#access").wait_for(state="visible")
    assert_gate(fresh)
    assert not saved_sessions(fresh)

    enter_passcode(fresh, passphrase=fixture.passphrase)
    assert_open(fresh)
    # Browser-local expiry is also honored; test it without waiting seven days.
    fresh.evaluate("""() => {
      const row = Object.entries(localStorage).find(([key]) => key.startsWith('nodeget-lg:session:'));
      const value = JSON.parse(row[1]); value.expiresAt = Date.now() - 1;
      localStorage.setItem(row[0], JSON.stringify(value));
    }""")
    fresh.reload(wait_until="domcontentloaded")
    fresh.locator("#access").wait_for(state="visible")
    assert_gate(fresh)
    assert not saved_sessions(fresh)

    enter_passcode(fresh, passphrase=fixture.passphrase)
    assert_open(fresh)
    fixture.sessions.clear()
    fresh.locator("#tab-ping").click()
    fresh.locator("#target").fill("example.com")
    fresh.locator("#run").click()
    fresh.locator("#access").wait_for(state="visible")
    assert_gate(fresh)
    assert not saved_sessions(fresh)
    enter_passcode(fresh, passphrase=fixture.passphrase)
    assert_open(fresh)
    fresh.locator("#logout").click()
    fresh.locator("#access").wait_for(state="visible")
    assert_gate(fresh)
    assert not saved_sessions(fresh)
    fresh.reload(wait_until="domcontentloaded")
    fresh.locator("#access").wait_for(state="visible")
    assert_gate(fresh)
    context.close()


def ephemeral_auth(browser, storage_denied=False, signed=True):
    context = browser.new_context()
    if storage_denied:
        context.add_init_script("""Object.defineProperty(window,'localStorage',{configurable:true,
          get(){throw new DOMException('Storage denied in fixture','SecurityError')}});""")
    fixture = AuthFixture(context, signed=signed)
    page = context.new_page()
    page.goto(ORG+PATH)
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    enter_passcode(page, remember=storage_denied or not signed)
    assert_open(page)
    if not storage_denied:
        assert not saved_sessions(page)
    fresh = context.new_page()
    fresh.goto(ORG+PATH)
    fresh.locator("#access").wait_for(state="visible")
    assert_gate(fresh)
    context.close()


def stale_tab_preserves_new_session(browser):
    context = browser.new_context()
    fixture = AuthFixture(context)
    old = context.new_page()
    old.goto(ORG+PATH)
    enter_passcode(old)
    assert_open(old)
    key, old_record = saved_sessions(old)[0]
    newer = context.new_page()
    newer.goto(ORG+PATH)
    assert_open(newer)
    # A later tab stores a fresh session. The old tab still holds the old session in memory.
    newest = session_response()
    fixture.sessions[newest["sessionToken"]] = newest["expiresAt"]
    newer.evaluate("([key,value]) => localStorage.setItem(key,JSON.stringify(value))", [key,newest])
    fixture.sessions.pop(old_record["sessionToken"])
    old.locator("#target").fill("example.com")
    old.locator("#run").click()
    old.locator("#access").wait_for(state="visible")
    assert_gate(old)
    assert saved_sessions(old)[0][1] == newest, "A stale 401 must not erase a newer tab's session"
    newer.reload()
    assert_open(newer)
    newer.locator("#target").fill("example.com")
    newer.locator("#run").click()
    newer.locator("#copybar").wait_for(state="visible")
    context.close()


def http_login(browser):
    context = browser.new_context()
    fixture = AuthFixture(context)
    page = context.new_page()
    page.goto(ORG.replace("https:", "http:")+PATH)
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    assert not page.locator("#remember").is_checked() and not page.locator("#remember").is_enabled()
    page.locator("#pass").fill(PASSPHRASE)
    page.get_by_role("button", name="解锁面板").click()
    assert_open(page)
    assert not saved_sessions(page)
    context.close()


def bootstrap_timeout(browser):
    context = browser.new_context()
    fixture = AuthFixture(context, protected=False)
    page = context.new_page()
    # Real AbortController/Fetch timeout, while fast-forwarding only the test clock.
    page.clock.install()
    fixture.held.add("bootstrap")
    page.goto(ORG+PATH, wait_until="domcontentloaded")
    fixture.wait_pending(page, "bootstrap")
    page.clock.fast_forward(16000)
    page.locator("#retry").wait_for(state="visible", timeout=5000)
    assert_gate(page)
    assert not page.locator("#access").is_visible()
    # Aborted request no longer has a receiver. New attempt is the only one that can reveal the dashboard.
    for _, route in fixture.pending:
        try:
            route.abort("aborted")
        except PlaywrightError:
            pass  # The browser has already cancelled this route.
    fixture.pending.clear()
    fixture.held.clear()
    page.locator("#retry").click()
    assert_open(page)
    context.close()


def first_paint_without_js(browser):
    # The raw response (before the script can add classes or fetch auth data) must already conceal the app.
    tag = re.search(r'<[^>]+\bid="app"[^>]*>', DEFAULT_HTML)
    assert tag and re.search(r'\bhidden\b', tag[0]) and re.search(r'\binert\b', tag[0]), "HTML itself must hide and disable app"
    context = browser.new_context(java_script_enabled=False)
    fixture = AuthFixture(context, protected=False)
    page = context.new_page()
    page.goto(ORG+PATH)
    assert_gate(page)
    assert not fixture.log
    context.close()


# Real Worker HTML + isolated mock resolver/run responses. Documentation
# addresses are intentionally non-routable and no request may contact an agent.
PEER_A = "10000000-0000-4000-8000-000000000001"
PEER_B = "10000000-0000-4000-8000-000000000002"
PEER_C = "10000000-0000-4000-8000-000000000003"
PEER_NODES = [{"id": PEER_A, "name": "源节点 A"}, {"id": PEER_B, "name": "目标 B"}, {"id": PEER_C, "name": "目标 C"}]
PEER_ADDRESSES = {
    PEER_B: {"ipv4": "192.0.2.20", "ipv6": "2001:db8::20", "source": "ip"},
    PEER_C: {"ipv4": None, "ipv6": "2001:db8::30", "source": "override"},
    PEER_A: {"ipv4": "192.0.2.10", "ipv6": None, "source": "override"},
}


class PeerFixture(AuthFixture):
    def __init__(self, context, *, protected=True, nodes=PEER_NODES, paths=(PATH, LEGACY)):
        self.lookups, self.runs = [], []
        self.nodes = nodes
        self.peer_errors = {}
        super().__init__(context, protected=protected, paths=paths)

    def serve(self, route):
        rq = route.request
        endpoint = parse_qs(urlsplit(rq.url).query).get("api", [""])[0]
        if endpoint == "peer":
            assert self.protected and rq.method == "POST"
            body = rq.post_data_json
            assert set(body) in ({"node", "peer"}, {"node", "peer", "override"})
            assert body["node"] in PEER_ADDRESSES and body["peer"] in PEER_ADDRESSES
            assert body["node"] != body["peer"], "Self target must never be dispatched"
            self.lookups.append(body)
        elif endpoint == "run":
            self.runs.append(rq.post_data_json)
        super().serve(route)

    def respond(self, api, route):
        rq = route.request
        token = rq.headers.get("x-lg-session")
        authorized = not self.protected or token in self.sessions
        if not authorized or api not in ("bootstrap", "peer"):
            return super().respond(api, route)
        if api == "bootstrap":
            rq.frame.evaluate("window.__lgValidated = true")
            return route.fulfill(json={**BOOT, "nodes": self.nodes, "publicMode": not self.protected})
        payload = rq.post_data_json
        peer = payload["peer"]
        if "override" in payload:
            # Browser tests mock only the wire result. Backend's real public-IP
            # validation and no-agent-task contract are also covered by TS tests.
            override = payload["override"]
            address = {"ipv4": None, "ipv6": None}
            try:
                assert isinstance(override, dict) and override and set(override) <= set(address)
                for key, raw in override.items():
                    ip = ipaddress.ip_address(raw)
                    assert ip.is_global and ip.version == int(key[-1])
                    address[key] = ip.compressed
            except (AssertionError, ValueError, TypeError):
                return route.fulfill(status=400, json={"error":"自定义入站地址必须是对应地址族的公网 IP。"})
            return route.fulfill(json={**address, "source":"custom"})
        if peer in self.peer_errors:
            status, text = self.peer_errors[peer]
            return route.fulfill(status=status, json={"error": text})
        return route.fulfill(json=PEER_ADDRESSES[peer])

    def wait_lookup(self, page, peer):
        deadline = time.monotonic() + 5
        while not any(endpoint == "peer" and route.request.post_data_json["peer"] == peer
                      for endpoint, route in self.pending):
            assert time.monotonic() < deadline, ("No pending peer request", peer, self.lookups)
            page.wait_for_timeout(20)
        assert page.locator("#run").is_disabled(), "An unresolved peer must not be used by a run"

    def resolve_lookup(self, peer):
        pending, self.pending = self.pending, []
        for api, route in pending:
            if api == "peer" and route.request.post_data_json["peer"] == peer:
                try:
                    self.respond(api, route)
                except PlaywrightError:
                    # Selecting a different source/destination or editing the
                    # target may cancel the actual browser request.
                    pass
            else:
                self.pending.append((api, route))


def peer_target_is(page, target):
    # Avoid wait_for_function: CSP intentionally prohibits the eval it may use.
    from playwright.sync_api import expect
    expect(page.locator("#target")).to_have_value(target, timeout=5000)


def choose_peer(page, peer):
    if not page.locator("#peerPick").is_visible():
        page.locator("#modePeer").click()
        page.locator("#peerPick").wait_for(state="visible")
    page.locator("#peerNode").select_option(peer)


def peer_public_mode(browser):
    context = browser.new_context()
    fixture = PeerFixture(context, protected=False)
    page = context.new_page()
    page.goto(ORG+PATH)
    assert_open(page)
    for mode in ("ping", "tcp", "http", "trace", "dns", "carriers"):
        page.locator("#tab-"+mode).click()
        assert not page.locator("#peerPanel").is_visible()
    assert fixture.lookups == [] and fixture.runs == []
    context.close()


def peer_diagnostics(browser):
    context = browser.new_context(viewport={"width": 390, "height": 844})
    fixture = PeerFixture(context)
    page = context.new_page()
    page.goto(ORG+PATH)
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    assert not page.locator("#peerPanel").is_visible() and fixture.lookups == []
    enter_passcode(page, remember=False)
    assert_open(page)
    page.locator("#nodes").select_option(PEER_A)
    assert page.locator("#peerPanel").is_visible()
    assert set(page.locator("#peerNode option").evaluate_all("nodes => nodes.map(n=>n.value)")) == {"", PEER_B, PEER_C}
    assert fixture.lookups == [] and fixture.runs == []

    # Selecting a target resolves exactly that target once; neither selection nor
    # address-family/mode switches run any diagnosis.
    choose_peer(page,PEER_B)
    peer_target_is(page, PEER_ADDRESSES[PEER_B]["ipv4"])
    assert fixture.lookups == [{"node": PEER_A, "peer": PEER_B}]
    page.locator("#peerIpv6").click()
    peer_target_is(page, "2001:db8::20")
    page.locator("#tab-trace").click()
    peer_target_is(page, "2001:db8::20")
    page.locator("#tab-tcp").click()
    peer_target_is(page, "[2001:db8::20]:443")
    page.locator("#tab-http").click()
    peer_target_is(page, "https://[2001:db8::20]/")
    page.locator("#peerIpv4").click()
    peer_target_is(page, "https://192.0.2.20/")
    assert len(fixture.lookups) == 1 and fixture.runs == []
    page.locator("#peerLookup").click()
    peer_target_is(page, "https://192.0.2.20/")
    assert len(fixture.lookups) == 2 and fixture.runs == []
    # Swapping is an explicit new resolution in the opposite direction,
    # including a v4-only peer. It must not start a diagnosis.
    page.locator("#peerSwap").click()
    peer_target_is(page, "https://192.0.2.10/")
    assert page.locator("#nodes").input_value() == PEER_B and page.locator("#peerNode").input_value() == PEER_A
    assert not page.locator("#peerIpv6").is_visible()
    assert fixture.lookups[-1] == {"node": PEER_B, "peer": PEER_A}
    page.locator("#peerSwap").click()
    peer_target_is(page, "https://192.0.2.20/")
    assert fixture.lookups[-1] == {"node": PEER_A, "peer": PEER_B}
    assert len(fixture.lookups) == 4 and fixture.runs == []
    assert page.locator("body").evaluate("() => document.documentElement.scrollWidth <= innerWidth")

    # DNS and national three-network diagnostics never resolve a peer.
    for mode in ("dns", "carriers"):
        page.locator("#tab-"+mode).click()
        assert not page.locator("#peerPanel").is_visible()
        assert "192.0.2.20" not in page.locator("#target").input_value()
    page.locator("#tab-tcp").click()
    assert page.locator("#peerNode").input_value() == ""
    page.locator("#target").fill("example.com:8443")
    choose_peer(page,PEER_B)
    peer_target_is(page, "192.0.2.20:8443")
    page.locator("#peerIpv6").click()
    peer_target_is(page, "[2001:db8::20]:8443")
    assert len(fixture.lookups) == 5 and fixture.runs == []
    page.locator("#run").click()
    page.locator("#copybar").wait_for(state="visible")
    assert fixture.runs == [{"node": PEER_A, "mode": "tcp", "target": "[2001:db8::20]:8443"}]

    # Normal shortcuts and manually typed inputs remain available.
    page.get_by_role("button", name="测试域名", exact=True).click()
    assert page.locator("#peerNode").input_value() == ""
    assert page.locator("#target").input_value().startswith("example.com:")
    assert len(fixture.runs) == 1 and len(fixture.lookups) == 5

    # Changing source removes the source from destination options, clear stale
    # destination/address even if an old lookup completes after the source change.
    page.locator("#tab-ping").click()
    fixture.held.add("peer")
    choose_peer(page,PEER_B)
    fixture.wait_lookup(page, PEER_B)
    page.locator("#nodes").select_option(PEER_B)
    assert set(page.locator("#peerNode option").evaluate_all("nodes => nodes.map(n=>n.value)")) == {"", PEER_A, PEER_C}
    fixture.resolve_lookup(PEER_B)
    assert page.locator("#peerNode").input_value() == ""
    assert "192.0.2.20" not in page.locator("#target").input_value()

    # Deliberately deliver lookups in reverse order. Destination C must win.
    page.locator("#nodes").select_option(PEER_A)
    choose_peer(page,PEER_B)
    fixture.wait_lookup(page, PEER_B)
    choose_peer(page,PEER_C)
    fixture.wait_lookup(page, PEER_C)
    fixture.resolve_lookup(PEER_C)
    peer_target_is(page, "2001:db8::30")
    assert not page.locator("#peerIpv4").is_visible()
    fixture.resolve_lookup(PEER_B)
    page.wait_for_timeout(100)
    peer_target_is(page, "2001:db8::30")
    assert len(fixture.runs) == 1

    # Manually entering a target while lookup is in flight preserves that text.
    choose_peer(page,PEER_B)
    fixture.wait_lookup(page, PEER_B)
    page.locator("#target").fill("example.com")
    fixture.resolve_lookup(PEER_B)
    page.wait_for_timeout(100)
    peer_target_is(page, "example.com")
    assert page.locator("#peerNode").input_value() == ""

    # Missing allow_ip, missing permissions, offline, timeout and no public IP:
    # each failure must leave manual entry usable, with no background diagnosis.
    fixture.held.clear()
    for code, text in [(403, "节点未允许读取公网 IP。"), (503, "Token 缺少 ip 任务权限。"),
                       (404, "目标节点不可见。"), (422, "目标没有公网地址。"), (504, "查询节点地址超时。")]:
        fixture.peer_errors[PEER_B] = (code, text)
        choose_peer(page,PEER_B)
        from playwright.sync_api import expect
        expect(page.locator("#peerStatus")).to_contain_text(text, timeout=5000)
        assert page.locator("#run").is_disabled()
        page.locator("#target").fill("example.com")
        assert page.locator("#target").is_enabled()
        assert len(fixture.runs) == 1
        assert page.locator("#peerNode").input_value() == ""
    fixture.peer_errors.clear()

    # Logout invalidates the pending peer lookup and clears any selected address.
    fixture.held.add("peer")
    choose_peer(page,PEER_C)
    fixture.wait_lookup(page, PEER_C)
    page.locator("#logout").click()
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    fixture.resolve_lookup(PEER_C)
    assert not page.locator("#peerPanel").is_visible()
    enter_passcode(page, remember=False)
    assert_open(page)
    assert page.locator("#peerNode").input_value() == ""
    assert "2001:db8::30" not in page.locator("#target").input_value()
    assert len(fixture.runs) == 1
    fixture.held.clear()
    fixture.sessions.clear()
    choose_peer(page,PEER_B)
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    assert not page.locator("#peerPanel").is_visible()
    context.close()


def one_peer_only(browser):
    context = browser.new_context()
    fixture = PeerFixture(context, nodes=PEER_NODES[:1])
    page = context.new_page()
    page.goto(ORG+PATH)
    enter_passcode(page, remember=False)
    assert_open(page)
    page.locator("#modePeer").click()
    page.locator("#peerPick").wait_for(state="visible")
    assert page.locator("#peerNode").is_disabled()
    assert page.locator("#peerLookup").is_disabled() and page.locator("#peerSwap").is_disabled()
    assert fixture.lookups == [] and fixture.runs == []
    context.close()

OTHER = "/nodeget/worker-route/another-lg/"
INBOUND_KEY = "nodeget-lg:peer-inbound:"
CUSTOM_B = {"ipv4": "1.1.1.1", "ipv6": "2606:4700:4700::1111"}
CUSTOM_A = {"ipv6": "2001:4860:4860::8888"}


def inbound_preferences(page):
    return dict(page.evaluate("""() => Object.entries(localStorage)
      .filter(([key]) => key.startsWith('nodeget-lg:peer-inbound:'))
      .map(([key, value]) => [key, JSON.parse(value)])"""))


def record_for(peer, path="/nodeget/worker-route/looking-glass"):
    return INBOUND_KEY + path + ":" + peer


def open_inbound_editor(page):
    page.locator("#peerSettings").click()
    page.locator("#peerEditor").wait_for(state="visible")


def fill_inbound_editor(page, ipv4="", ipv6=""):
    page.locator("#peerIn4").fill(ipv4)
    page.locator("#peerIn6").fill(ipv6)


def save_inbound(page, ipv4="", ipv6=""):
    open_inbound_editor(page)
    fill_inbound_editor(page, ipv4, ipv6)
    page.locator("#peerSave").click()
    page.locator("#peerEditor").wait_for(state="hidden")


def count_auto(fixture):
    return sum("override" not in p for p in fixture.lookups)


def assert_no_custom_on_screen(page):
    assert not page.locator("#peerEditor").is_visible()
    body = page.locator("body").inner_text()
    assert all(value not in body for value in [*CUSTOM_B.values(), *CUSTOM_A.values()])
    assert page.locator("#peerIn4").input_value() == ""
    assert page.locator("#peerIn6").input_value() == ""


def inbound_settings(browser):
    context = browser.new_context(viewport={"width": 320, "height": 780})
    context.add_init_script("""(() => {
      window.__lgInboundReads = [];
      const get = Storage.prototype.getItem;
      Storage.prototype.getItem = function(key) {
        if (String(key).startsWith('nodeget-lg:peer-inbound:'))
          window.__lgInboundReads.push({key,validated:window.__lgValidated===true});
        return get.call(this,key);
      };
    })()""")
    fixture = PeerFixture(context, paths=(PATH, LEGACY, OTHER))
    page = context.new_page()
    page.goto(ORG+PATH)
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    assert_no_custom_on_screen(page)
    assert not page.evaluate("window.__lgInboundReads")
    enter_passcode(page, remember=False)
    assert_open(page)
    page.locator("#nodes").select_option(PEER_A)
    choose_peer(page,PEER_B)
    peer_target_is(page, "192.0.2.20")
    assert count_auto(fixture) == 1 and not fixture.runs

    # Saving addresses requires only the exact custom validation request, not
    # another automatic IP task. The canonical server response is what persists.
    initial_calls = len(fixture.lookups)
    save_inbound(page, "  " + CUSTOM_B["ipv4"] + "  ", "[2606:4700:4700:0:0:0:0:1111]")
    peer_target_is(page, CUSTOM_B["ipv4"])
    assert page.locator("#peerSource").inner_text() == "浏览器入站设置"
    assert len(fixture.lookups) == initial_calls + 1 and count_auto(fixture) == 1
    assert fixture.lookups[-1]["peer"] == PEER_B and "override" in fixture.lookups[-1]
    assert inbound_preferences(page)[record_for(PEER_B)] == CUSTOM_B
    assert "自定义入站" in page.locator("#peerHint").inner_text()
    assert "自定义入站" in page.locator("#peerNode option:checked").inner_text()
    assert page.locator("body").evaluate("() => document.documentElement.scrollWidth <= innerWidth")
    assert not fixture.runs

    # Both address families and manually changed TCP ports survive appropriate
    # target formatting. Swap to a v4-only node clearly marks the v6 fallback.
    page.locator("#peerIpv6").click()
    peer_target_is(page, CUSTOM_B["ipv6"])
    page.locator("#tab-tcp").click()
    peer_target_is(page, "[2606:4700:4700::1111]:443")
    page.locator("#target").fill("[2606:4700:4700::1111]:8443")
    page.locator("#peerSwap").click()
    peer_target_is(page, "192.0.2.10:8443")
    assert page.locator("#nodes").input_value() == PEER_B and page.locator("#peerNode").input_value() == PEER_A
    fallback_text = page.locator("#peerStatus").inner_text() + page.locator("#peerHint").inner_text()
    assert "IPv6" in fallback_text and "不可用" in fallback_text, fallback_text
    assert not page.locator("#peerIpv6").is_visible()
    assert fixture.lookups[-1] == {"node": PEER_B, "peer": PEER_A}

    # Save only v6 for A. Native v4 must not be silently merged into a custom
    # address, and switching back to dual-stack B keeps the chosen v6.
    automatic = count_auto(fixture)
    save_inbound(page, ipv6=CUSTOM_A["ipv6"])
    peer_target_is(page, "[2001:4860:4860::8888]:8443")
    assert not page.locator("#peerIpv4").is_visible()
    assert count_auto(fixture) == automatic
    assert inbound_preferences(page)[record_for(PEER_A)] == CUSTOM_A
    page.locator("#peerSwap").click()
    peer_target_is(page, "[2606:4700:4700::1111]:8443")
    assert fixture.lookups[-1] == {"node": PEER_A, "peer": PEER_B, "override": CUSTOM_B}
    assert count_auto(fixture) == automatic and not fixture.runs

    # An explicit start is still the only diagnostic dispatch.
    page.locator("#run").click()
    page.locator("#copybar").wait_for(state="visible")
    assert fixture.runs == [{"node":PEER_A,"mode":"tcp","target":"[2606:4700:4700::1111]:8443"}]

    # Rejected edited address must not overwrite the previously valid saved copy.
    open_inbound_editor(page)
    assert page.locator("#peerIn4").input_value() == CUSTOM_B["ipv4"]
    fill_inbound_editor(page, "10.0.0.1", CUSTOM_B["ipv6"])
    page.locator("#peerSave").click()
    from playwright.sync_api import expect
    expect(page.locator("#peerEditStatus")).to_contain_text("公网", timeout=5000)
    assert page.locator("#peerEditor").is_visible()
    assert inbound_preferences(page)[record_for(PEER_B)] == CUSTOM_B
    assert count_auto(fixture) == automatic and len(fixture.runs) == 1
    page.locator("#peerCancel").click()
    page.locator("#peerEditor").wait_for(state="hidden")

    # A previous save completing after target selection has changed must not
    # alter the new target or persisted record.
    open_inbound_editor(page)
    fill_inbound_editor(page, "8.8.8.8", CUSTOM_B["ipv6"])
    fixture.held.add("peer")
    page.locator("#peerSave").click()
    fixture.wait_lookup(page, PEER_B)
    choose_peer(page,PEER_C)
    fixture.wait_lookup(page, PEER_C)
    fixture.resolve_lookup(PEER_C)
    fixture.resolve_lookup(PEER_B)
    page.wait_for_timeout(100)
    assert page.locator("#peerNode").input_value() == PEER_C
    assert "2001:db8::30" in page.locator("#target").input_value()
    assert inbound_preferences(page)[record_for(PEER_B)] == CUSTOM_B
    fixture.held.clear()

    # Even though preferences remain on this browser, locked/other route pages
    # must neither display nor query them before a verified login.
    page.reload()
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    assert_no_custom_on_screen(page)
    assert not page.evaluate("window.__lgInboundReads")
    count = len(fixture.lookups)
    enter_passcode(page, remember=False)
    assert_open(page)
    assert len(fixture.lookups) == count
    page.locator("#nodes").select_option(PEER_A)
    choose_peer(page,PEER_B)
    peer_target_is(page, CUSTOM_B["ipv4"])
    assert fixture.lookups[-1]["override"] == CUSTOM_B
    assert all(entry["validated"] for entry in page.evaluate("window.__lgInboundReads"))

    another = context.new_page()
    another.goto(ORG+OTHER)
    enter_passcode(another, remember=False)
    assert_open(another)
    another.locator("#nodes").select_option(PEER_A)
    choose_peer(another, PEER_B)
    peer_target_is(another, "192.0.2.20")
    assert fixture.lookups[-1] == {"node":PEER_A,"peer":PEER_B}
    # Keep one other route preference to prove the bulk clear is scoped.
    save_inbound(another, "8.8.8.8")
    peer_target_is(another,"8.8.8.8")
    other_key = record_for(PEER_B, OTHER.rstrip("/"))
    assert inbound_preferences(another)[other_key] == {"ipv4":"8.8.8.8"}
    another.close()

    page.locator("#logout").click()
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    assert_no_custom_on_screen(page)
    assert inbound_preferences(page)[record_for(PEER_B)] == CUSTOM_B
    count = len(fixture.lookups)
    fixture.protected = False
    page.reload()
    assert_open(page)
    assert not page.locator("#peerPanel").is_visible()
    assert_no_custom_on_screen(page)
    assert not page.evaluate("window.__lgInboundReads")
    assert len(fixture.lookups) == count

    fixture.protected = True
    page.reload()
    enter_passcode(page, remember=False)
    assert_open(page)
    page.locator("#nodes").select_option(PEER_A)
    choose_peer(page,PEER_B)
    peer_target_is(page,CUSTOM_B["ipv4"])
    open_inbound_editor(page)
    count = len(fixture.lookups)
    page.locator("#peerRestore").click()
    page.locator("#peerEditor").wait_for(state="hidden")
    assert record_for(PEER_B) not in inbound_preferences(page)
    assert inbound_preferences(page)[record_for(PEER_A)] == CUSTOM_A
    assert page.locator("#peerNode").input_value() == PEER_B
    assert page.locator("#target").input_value() == ""
    assert page.locator("#run").is_disabled()
    assert not page.locator("#peerAddresses").is_visible()
    assert page.locator("#peerSource").inner_text() == ""
    assert len(fixture.lookups) == count, "Clearing custom settings must not silently query an agent"
    page.locator("#peerLookup").click()
    peer_target_is(page,"192.0.2.20")
    assert fixture.lookups[-1] == {"node":PEER_A,"peer":PEER_B}
    assert "自定义入站" not in page.locator("#peerNode option:checked").inner_text()
    assert len(fixture.runs) == 1

    # "Clear all" is an explicit confirmation, includes offline peers of this
    # Worker only, and neither queries a node nor touches unrelated settings.
    offline_key = record_for("10000000-0000-4000-8000-000000000099")
    page.evaluate("([key,value]) => {localStorage.setItem(key,JSON.stringify(value));localStorage.setItem('fixture:keep','yes')}",
                  [offline_key, {"ipv4":"9.9.9.9"}])
    saved = inbound_preferences(page)
    open_inbound_editor(page)
    page.locator("#peerClearAll").click()
    page.locator("#peerClearConfirm").wait_for(state="visible")
    page.locator("#peerAbortClear").click()
    assert inbound_preferences(page) == saved
    page.locator("#peerClearAll").click()
    count = len(fixture.lookups)
    page.locator("#peerConfirmClear").click()
    page.locator("#peerEditor").wait_for(state="hidden")
    assert inbound_preferences(page) == {other_key:{"ipv4":"8.8.8.8"}}
    assert page.evaluate("localStorage.getItem('fixture:keep')") == "yes"
    assert page.locator("#target").input_value() == "" and len(fixture.lookups) == count
    assert page.locator("#run").is_disabled()
    assert len(fixture.runs) == 1

    # Malformed localStorage must not break bootstrap or leak into the target box.
    page.evaluate("""(key) => localStorage.setItem(key, '{not-json')""", record_for(PEER_B))
    page.reload()
    enter_passcode(page, remember=False)
    assert_open(page)
    page.locator("#nodes").select_option(PEER_A)
    choose_peer(page,PEER_B)
    peer_target_is(page, "192.0.2.20")
    assert "自定义入站" not in page.locator("#peerHint").inner_text()
    context.close()


def inbound_volatile(browser, *, storage_denied=False, http=False):
    context = browser.new_context()
    if storage_denied:
        context.add_init_script("""Object.defineProperty(window,'localStorage',{configurable:true,
          get(){throw new DOMException('Storage blocked in fixture','SecurityError')}});""")
    fixture = PeerFixture(context)
    page = context.new_page()
    origin = ORG.replace("https:", "http:") if http else ORG
    page.goto(origin+PATH)
    page.locator("#access").wait_for(state="visible")
    if http:
        page.locator("#pass").fill(PASSPHRASE)
        page.get_by_role("button", name="解锁面板").click()
    else:
        enter_passcode(page, remember=False)
    assert_open(page)
    page.locator("#nodes").select_option(PEER_A)
    choose_peer(page,PEER_B)
    peer_target_is(page,"192.0.2.20")
    save_inbound(page,CUSTOM_B["ipv4"],CUSTOM_B["ipv6"])
    peer_target_is(page,CUSTOM_B["ipv4"])
    choose_peer(page,PEER_C)
    peer_target_is(page,"2001:db8::30")
    choose_peer(page,PEER_B)
    peer_target_is(page,CUSTOM_B["ipv4"])
    assert fixture.lookups[-1]["override"] == CUSTOM_B
    if not storage_denied:
        assert inbound_preferences(page) == {}
    page.reload()
    page.locator("#access").wait_for(state="visible")
    assert_gate(page)
    assert_no_custom_on_screen(page)
    if http:
        page.locator("#pass").fill(PASSPHRASE)
        page.get_by_role("button", name="解锁面板").click()
    else:
        enter_passcode(page, remember=False)
    assert_open(page)
    page.locator("#nodes").select_option(PEER_A)
    choose_peer(page,PEER_B)
    peer_target_is(page,"192.0.2.20")
    assert fixture.lookups[-1] == {"node":PEER_A,"peer":PEER_B}
    assert not fixture.runs
    context.close()



if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.environ.get("CHROMIUM") or None, args=["--no-sandbox", "--test-third-party-cookie-phaseout"])
        for dimensions, iframe in [({"width": 1280, "height": 800}, False), ({"width": 360, "height": 740}, True)]:
            page = browser.new_page(viewport=dimensions)
            test(page, iframe)
            page.close()
            print("PASS:", dimensions, "iframe" if iframe else "direct")
        page = browser.new_page()
        def deny_fixture(route):
            uri = urlsplit(route.request.url)
            if uri.hostname in ("fonts.googleapis.com", "fonts.gstatic.com"):
                return route.fulfill(content_type="text/css", body="")
            if uri.netloc == 'board.test' and uri.path == '/dashboard':
                return route.fulfill(content_type='text/html', body='<iframe sandbox="allow-scripts allow-same-origin allow-forms allow-popups" src="'+ORG+LEGACY+FRAGMENT+'"></iframe>')
            assert uri.netloc == 'panel.test' and uri.path.endswith('/index.html') and not uri.query
            return route.fulfill(content_type='text/html', headers={**DEFAULT_HEADERS, 'Content-Security-Policy':"frame-ancestors 'self'"}, body=DEFAULT_HTML)
        page.route("**/*",deny_fixture)
        page.goto(BOARD+'/dashboard',wait_until='load')
        assert page.frame_locator('iframe').locator('#heading').count() == 0
        print("PASS: cross-origin shortcut rejected by simulated Caddy frame-ancestors")
        page.close()
        # Actual Chromium proof even with NodeGet's CSP header stripped: the
        # hash-authorized app runs, an injected unapproved script does not.
        page = browser.new_page()
        def verify_meta(route):
            uri=urlsplit(route.request.url)
            if uri.hostname in ("fonts.googleapis.com", "fonts.gstatic.com"):
                return route.fulfill(content_type="text/css", body="")
            assert uri.netloc == 'panel.test' and uri.path == PATH
            if uri.query:
                assert parse_qs(uri.query).get("api") == ["bootstrap"]
                return route.fulfill(json=BOOT)
            html=DEFAULT_HTML.replace("</head>", "<script>window.__lgUntrustedScript = 1;</script></head>")
            return route.fulfill(content_type="text/html",headers=DEFAULT_HEADERS,body=html)
        page.route("**/*",verify_meta)
        page.goto(ORG+PATH)
        page.locator("#run").wait_for(state="visible")
        page.locator("#run:enabled").wait_for(state="visible")
        assert page.evaluate("window.__lgUntrustedScript === undefined")
        print("PASS: actual meta CSP blocks unapproved inline script without CSP response header")
        page.close()
        first_paint_without_js(browser)
        print("PASS: fail-closed first paint before any JS")
        auth_flow(browser)
        print("PASS: slow auth gate, remembered refresh/new tab, transient failure, expiry/rotation and logout")
        ephemeral_auth(browser)
        ephemeral_auth(browser, storage_denied=True)
        ephemeral_auth(browser, signed=False)
        print("PASS: ephemeral and storage-denied authentication; unsupported signing falls back to memory only")
        bootstrap_timeout(browser)
        print("PASS: delayed bootstrap timeout remains locked, then retries safely")
        stale_tab_preserves_new_session(browser)
        http_login(browser)
        print("PASS: stale tab preserves newer session; HTTP never persists login")
        peer_public_mode(browser)
        peer_diagnostics(browser)
        one_peer_only(browser)
        print("PASS: authorized peer chooser, dual-stack formatting, explicit run, manual fallback and stale lookups")
        inbound_settings(browser)
        print("PASS: inbound custom IP editing, canonical per-node preferences, swaps, locked/route isolation, clear and stale saves")
        inbound_volatile(browser, storage_denied=True)
        inbound_volatile(browser, http=True)
        print("PASS: custom inbound preferences remain memory-only if storage is denied or HTTP is used")
        browser.close()
