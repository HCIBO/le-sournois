from __future__ import annotations

import sys
import time
from http.server import HTTPServer

from .config import load_config, ConfigError
from . import waf
from .bridge import make_handler
from .acquire.base import friendly_error
from .security import append_private

_FETCH_JS = r"""
async ({method, url, headers, body}) => {
  const opts = { method, headers, credentials: 'include', redirect: 'manual' };
  if (body !== null && body !== undefined && !['GET','HEAD'].includes(method)) opts.body = body;
  let resp;
  try { resp = await fetch(url, opts); }
  catch (e) { return { error: 'fetch failed: ' + e }; }
  const h = {};
  resp.headers.forEach((v, k) => { h[k] = v; });
  let text = '';
  try { text = await resp.text(); } catch (e) { text = ''; }
  return { code: resp.status, headers: h, body: text, type: resp.type, finalUrl: resp.url };
}
"""


def _origin(url: str) -> str:
    from urllib.parse import urlsplit
    s = urlsplit(url)
    return f"{s.scheme}://{s.netloc}"


class BrowserBridge:
    def __init__(self, domain: str, headless: bool = True, timeout: float = 30.0,
                 log_path: str | None = None):
        self.domain = domain
        self.headless = headless
        self.timeout = timeout
        self.log_path = log_path
        self._page = None
        self._pw = None
        self._browser = None
        self._warmed = set()

    def start(self):
        from playwright.sync_api import sync_playwright
        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(headless=self.headless)
        ctx = self._browser.new_context()
        self._page = ctx.new_page()
        self._ctx = ctx
        self._warm(f"https://{self.domain}")

    def _is_challenge_now(self) -> bool:
        try:
            title = (self._page.title() or "").lower()
        except Exception:
            title = ""
        if any(m in title for m in ("attention required", "just a moment", "access denied")):
            return True
        try:
            return _interstitial(self._page.content())
        except Exception:
            return False

    def _goto_solved(self, url: str):
        resp = self._page.goto(url, wait_until="domcontentloaded", timeout=self.timeout * 1000)
        deadline = time.time() + self.timeout
        was_challenge = False
        while time.time() < deadline and self._is_challenge_now():
            was_challenge = True
            self._page.wait_for_timeout(1500)
        if was_challenge:
            try:
                resp = self._page.reload(wait_until="domcontentloaded", timeout=self.timeout * 1000)
            except Exception:
                pass
        status = resp.status if resp else 0
        return status, self._page.content()

    def _warm(self, origin: str):
        if origin in self._warmed:
            return
        print(f"[browser-bridge] solving challenge at {origin}/ ...", file=sys.stderr)
        status, _ = self._goto_solved(origin + "/")
        self._warmed.add(origin)
        cookies = {c["name"]: c["value"] for c in self._ctx.cookies()}
        clearance = [n for n in cookies if waf.relevant_cookie(n)]
        print(f"[browser-bridge] {origin} ready (status {status}) — "
              f"{'clearance: ' + ', '.join(clearance) if clearance else 'no clearance cookie'}",
              file=sys.stderr)

    transport_label = "BROWSER/Chromium"
    tls_label = "chromium-network-stack"

    def send(self, method, url, headers, body_b64, ctype, pins=None):
        if self._page is None:
            return {"error": "browser not started"}
        import base64
        headers = {k: v for k, v in (headers or [])}
        body = base64.b64decode(body_b64).decode("utf-8", "replace") if body_b64 else None
        origin = _origin(url)
        try:
            self._warm(origin)
        except Exception as e:
            return {"error": f"warm {origin} failed: {e}"}
        h = {k: v for k, v in (headers or {}).items() if k.lower() not in ("host", "user-agent", "content-length")}
        if ctype:
            h["Content-Type"] = ctype
        try:
            out = self._page.evaluate(_FETCH_JS, {"method": method, "url": url, "headers": h, "body": body})
        except Exception as e:
            return {"error": f"evaluate failed: {e}"}
        if isinstance(out, dict) and out.get("type") == "opaqueredirect":
            return {"code": 502, "headers": {}, "body": "",
                    "redirectBlocked": "browser-opaque-redirect (not followed; Location hidden by browser)"}
        if isinstance(out, dict) and out.get("code") and waf.is_challenge(out["code"], out.get("headers", {}), out.get("body", "")):
            print("[browser-bridge] response challenged — re-solving origin...", file=sys.stderr)
            self._warmed.discard(origin)
            try:
                self._warm(origin)
                out = self._page.evaluate(_FETCH_JS, {"method": method, "url": url, "headers": h, "body": body})
            except Exception as e:
                return {"error": f"re-solve failed: {e}"}
        return out

    def log(self, entry: dict):
        if not self.log_path:
            return
        import json
        append_private(self.log_path, json.dumps(entry, ensure_ascii=False) + "\n")

    def stop(self):
        try:
            if self._browser:
                self._browser.close()
            if self._pw:
                self._pw.stop()
        except Exception:
            pass


def _interstitial(body: str) -> bool:
    low = body.lower()
    return any(m in low for m in ("just a moment", "checking your browser",
                                  "verifying you are human", "attention required",
                                  "please enable javascript and cookies"))


def serve_browser(args):
    cfg = load_config(args.config)
    try:
        cfg.require_authorized()
    except ConfigError as e:
        print(e, file=sys.stderr)
        return 2
    guard = cfg.guard()
    v = guard.check(args.domain, count=False)
    if not v:
        print(f"refusing: {args.domain} -> {v.reason}", file=sys.stderr)
        return 2

    log_path = None
    if cfg.context_store:
        from pathlib import Path
        d = Path(cfg.context_store).parent
        from .security import ensure_private_dir
        ensure_private_dir(d)
        log_path = str(d / "bridge_traffic.jsonl")

    bridge = BrowserBridge(domain=args.domain, headless=not getattr(args, "headful", False),
                           log_path=log_path)
    handler = make_handler(bridge, guard, follow=False)
    addr = (args.bind, args.port)
    try:
        server = HTTPServer(addr, handler)
    except OSError as e:
        print(f"refusing: cannot listen on {addr[0]}:{addr[1]} — {e}", file=sys.stderr)
        print("  the port is already in use. Stop the other instance, or pass --port <n>.",
              file=sys.stderr)
        return 2
    try:
        bridge.start()
    except Exception as e:
        server.server_close()
        bridge.stop()
        print(f"refusing: could not start the browser bridge — {friendly_error(e)}", file=sys.stderr)
        return 2

    print(f"\n[le-sournois] browser bridge on http://{addr[0]}:{addr[1]}", file=sys.stderr)
    print(f"  curl: curl http://{addr[0]}:{addr[1]}/<path> -H 'Host: {args.domain}'", file=sys.stderr)
    print(f"  (single-threaded; requests go through the live browser) Ctrl-C to stop\n", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        bridge.stop()
    return 0
