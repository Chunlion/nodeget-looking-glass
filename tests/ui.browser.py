"""After npm run build, optional actual-browser smoke: python -m pip install playwright; playwright install chromium; python tests/ui.browser.py.
No Agent, Token, or external network needed. All HTTP is fulfilled by fixtures.
"""
import json
import subprocess
import os
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

from playwright.sync_api import sync_playwright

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
    flags = {"locked": iframe, "fail": False, "empty": False, "fallback": False}
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda msg: errors.append(msg.text) if "violates the following" in msg.text else None)

    def serve(route):
        req = route.request
        uri = urlsplit(req.url)
        if uri.hostname in ("fonts.googleapis.com", "fonts.gstatic.com"):
            return route.continue_()
        assert uri.hostname in ("panel.test", "board.test"), req.url
        assert "token=nothing" not in repr([req.url, req.headers, req.post_data])
        if uri.path == "/dashboard":
            return route.fulfill(content_type="text/html", body='<meta name="viewport" content="width=device-width,initial-scale=1"><style>body{margin:0}iframe{display:block;width:100%;height:100vh;border:0}</style><iframe sandbox="allow-scripts allow-same-origin allow-forms allow-popups" src="' + ORG + LEGACY + FRAGMENT + '"></iframe>')
        assert uri.hostname == "panel.test" and uri.path == (LEGACY if iframe else PATH), req.url
        api = parse_qs(uri.query).get("api", [""])[0]
        if not api:
            return route.fulfill(content_type="text/html;charset=utf-8", headers=BOARD_HEADERS if iframe else DEFAULT_HEADERS, body=BOARD_HTML if iframe else DEFAULT_HTML)
        if iframe:
            assert "cookie" not in req.all_headers(), "No iframe API request may depend on cookies"
        if flags["locked"] and req.headers.get("x-lg-passcode") != "fixture-only":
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
        ui.locator("#bootNotice").wait_for(state="visible")
        assert "没有可用" in ui.locator("#bootNotice").inner_text()
        assert ui.locator("#run").is_disabled()
    assert not errors, errors
    assert len(seen) == 8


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
                return route.continue_()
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
                return route.continue_()
            assert uri.netloc == 'panel.test' and uri.path == PATH
            if uri.query:
                assert parse_qs(uri.query).get("api") == ["bootstrap"]
                return route.fulfill(json=BOOT)
            html=DEFAULT_HTML.replace("</head>", "<script>window.__lgUntrustedScript = 1;</script></head>")
            return route.fulfill(content_type="text/html",headers=DEFAULT_HEADERS,body=html)
        page.route("**/*",verify_meta)
        page.goto(ORG+PATH)
        page.locator("#run").wait_for(state="visible")
        page.wait_for_function("document.querySelector('#run').disabled === false")
        assert page.evaluate("window.__lgUntrustedScript === undefined")
        print("PASS: actual meta CSP blocks unapproved inline script without CSP response header")
        page.close()
        browser.close()
