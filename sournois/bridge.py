from __future__ import annotations

import base64
import json
import os
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

from .config import load_config, ConfigError
from .security import normalize_host, append_private, Verdict
from .acquire.mobile import build_agent
from . import device as D

DROP_REQ = {"host", "content-length", "connection", "accept-encoding",
            "transfer-encoding", "proxy-connection", "keep-alive", "te", "upgrade"}
DROP_RESP = {"content-length", "content-encoding", "transfer-encoding",
             "connection", "keep-alive"}


class AppBridge:
    transport_label = "MOBILE/OkHttp"
    tls_label = "app-network-stack"

    def __init__(self, package: str, device_id: str | None, domain: str,
                 log_path: str | None = None, mode: str = "clean",
                 attach: bool = False):
        self.package = package
        self.device_id = device_id
        self.domain = domain
        self.log_path = log_path
        self.mode = mode
        self.attach_mode = attach
        self._lock = threading.Lock()
        self._script = None
        self._pid = None

    def _on_detached(self, reason, crash):
        print(f"[!] app detached ({reason}), will respawn on next request", file=sys.stderr)
        self._script = None

    def _on_message(self, message, data):
        if message.get("type") == "error":
            print(f"[agent error] {message.get('description', '')}", file=sys.stderr)
            return
        p = message.get("payload") or {}
        t = p.get("type", "")
        if t in ("info", "warn"):
            print(f"[agent {t}] {p.get('msg', '')}", file=sys.stderr)
        elif t == "traffic":
            print(f"[traffic] {p.get('method')} {p.get('url')} -> {p.get('code')}", file=sys.stderr)
        elif t == "req":
            print(f"[harvest] captured request to {p.get('url', '?')}", file=sys.stderr)

    def start(self):
        with self._lock:
            self._start_locked()

    def _start_locked(self):
        bundle = build_agent()
        dev = D.get_frida_device(self.device_id)

        if self.attach_mode:
            pid = self._resolve_pid(dev)
            session = dev.attach(pid)
            session.on("detached", self._on_detached)
            script = session.create_script(bundle)
            script.on("message", self._on_message)
            script.load()
            platform = script.exports_sync.arm(self.domain)
            self._pid = pid
            print(f"[bridge] attached to {self.package} (pid {pid}, {platform}), "
                  f"waiting for a request...", file=sys.stderr)
            time.sleep(3)
        else:
            self._pid = dev.spawn([self.package])
            session = dev.attach(self._pid)
            session.on("detached", self._on_detached)
            script = session.create_script(bundle)
            script.on("message", self._on_message)
            script.load()
            platform = script.exports_sync.arm(self.domain)
            dev.resume(self._pid)
            print(f"[bridge] app spawned (pid {self._pid}, {platform}), waiting for boot...",
                  file=sys.stderr)
            time.sleep(8)

        self._script = script
        has = script.exports_sync.has_client()
        if has:
            print("[bridge] app OkHttpClient captured — transport ready", file=sys.stderr)
        else:
            print("[bridge] WARNING: no app client captured yet. Use the app on the device "
                  "to trigger a network request, then try again.", file=sys.stderr)

    def stop(self):
        with self._lock:
            script, self._script = self._script, None
            pid, self._pid = self._pid, None
            try:
                if script is not None:
                    script.unload()
            except Exception:
                pass
            if pid is not None and not self.attach_mode:
                try:
                    D.get_frida_device(self.device_id).kill(pid)
                except Exception:
                    pass

    def _resolve_pid(self, dev):
        try:
            for app in dev.enumerate_applications():
                if app.identifier == self.package and app.pid:
                    return app.pid
        except Exception:
            pass
        raise RuntimeError(f"{self.package} is not running — launch it on the device first")

    def send(self, method: str, url: str, header_list, body_b64, ctype,
             pins: dict | None = None, timeout: float = 30.0) -> dict:
        with self._lock:
            if self._script is None:
                print("[bridge] respawning app...", file=sys.stderr)
                try:
                    self._start_locked()
                except Exception as e:
                    return {"error": f"respawn failed: {e}"}
            script = self._script
        with ThreadPoolExecutor(max_workers=1) as ex:
            fut = ex.submit(script.exports_sync.req, method, url, header_list, body_b64,
                            ctype, self.mode, pins or {})
            try:
                return fut.result(timeout=timeout)
            except FuturesTimeout:
                self._script = None
                return {"error": f"RPC timeout after {timeout:.0f}s (app or request hung)"}
            except Exception as e:
                self._script = None
                return {"error": repr(e)}

    def pin_stats(self) -> dict:
        with self._lock:
            return self._script.exports_sync.pin_stats() if self._script else {}

    def pin_probe(self, pinned_host: str, pinned_ip: str, other_host: str) -> dict:
        with self._lock:
            return self._script.exports_sync.pin_probe(pinned_host, pinned_ip, other_host)

    def evict(self) -> int:
        with self._lock:
            if self._script is None:
                return 0
            return self._script.exports_sync.evict()

    def log(self, entry: dict):
        if not self.log_path:
            return
        append_private(self.log_path, json.dumps(entry, ensure_ascii=False) + "\n")


REDIRECT_CODES = (301, 302, 303, 307, 308)
CROSS_HOST_DROP = {"cookie", "authorization", "proxy-authorization"}


def _header(out: dict, name: str):
    name = name.lower()
    for k, v in out.get("headerList") or []:
        if k.lower() == name:
            return v
    for k, v in (out.get("headers") or {}).items():
        if k.lower() == name:
            return v
    return None


def _origin(url: str):
    sp = urlsplit(url)
    scheme = (sp.scheme or "").lower()
    try:
        port = sp.port
    except ValueError:
        port = None
    return (scheme, normalize_host(sp.netloc), port or {"https": 443, "http": 80}.get(scheme))


def _canon_url(url: str, host: str) -> str:
    sp = urlsplit(url)
    port = sp.port
    h = f"[{host}]" if ":" in host else host
    return urlunsplit((sp.scheme.lower(), h + (f":{port}" if port else ""),
                       sp.path or "/", sp.query, ""))


def follow_redirects(send_fn, guard, method, url, header_list, body_b64, ctype,
                     follow: bool = True, max_hops: int = 5) -> dict:
    orig = _origin(url)
    hops: list[int] = []
    jar: dict[str, dict[str, str]] = {}
    cur_method, cur_url, cur_body, cur_ctype = method, url, body_b64, ctype
    last: dict | None = None
    for hop in range(max_hops + 1):
        netloc = urlsplit(cur_url).netloc
        v = guard.check(netloc)
        if not v:
            if hop == 0 or last is None:
                return {"refused": v}
            last["hops"] = hops
            last["redirectBlocked"] = f"{v.reason} -> {netloc}"
            return last
        try:
            cur_url = _canon_url(cur_url, v.host)
        except ValueError:
            bad = Verdict(False, "invalid-port", v.host, status=400)
            if hop == 0 or last is None:
                return {"refused": bad}
            last["hops"] = hops
            last["redirectBlocked"] = f"invalid-port -> {netloc}"
            return last

        same_origin = _origin(cur_url) == orig
        hdrs = header_list if same_origin else [
            p for p in header_list if p[0].lower() not in CROSS_HOST_DROP]
        okey = _origin(cur_url)
        if okey in jar:
            chain = "; ".join(f"{k}={val}" for k, val in jar[okey].items())
            existing = [p[1] for p in hdrs if p[0].lower() == "cookie"]
            hdrs = [p for p in hdrs if p[0].lower() != "cookie"]
            hdrs.append(["Cookie", "; ".join(existing + [chain])])

        out = send_fn(cur_method, cur_url, hdrs, cur_body, cur_ctype, pins={v.host: v.ips})
        if out.get("error"):
            out["hops"] = hops
            return out
        out["pinned"] = {v.host: v.ips}
        for c in out.get("cookies") or []:
            if "=" in c:
                k, val = c.split("=", 1)
                jar.setdefault(_origin(cur_url), {})[k.strip()] = val.strip()
        last = out

        code, loc = out.get("code"), _header(out, "location")
        if not (follow and code in REDIRECT_CODES and loc):
            out["hops"] = hops
            return out
        if hop == max_hops:
            out["hops"] = hops
            out["redirectBlocked"] = "redirect-limit"
            return out
        nxt = urljoin(cur_url, loc)
        if urlsplit(nxt).scheme not in ("http", "https"):
            out["hops"] = hops
            out["redirectBlocked"] = f"bad-scheme -> {nxt[:80]}"
            return out
        hops.append(code)
        if code == 303 or (code in (301, 302) and cur_method == "POST"):
            if cur_method != "HEAD":
                cur_method = "GET"
            cur_body, cur_ctype = None, None
            header_list = [p for p in header_list if p[0].lower() != "content-type"]
        cur_url = nxt
    return last or {"error": "no response"}


MAX_BODY = 32 * 1024 * 1024
MAX_LINE = 8192
MAX_TRAILERS = 64


class BodyError(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status


def _read_body(handler, max_body: int = MAX_BODY):
    te = (handler.headers.get("Transfer-Encoding") or "").strip().lower()
    cls = handler.headers.get_all("Content-Length") or []
    if te and cls:
        raise BodyError(400, "both Content-Length and Transfer-Encoding")
    if len(cls) > 1:
        raise BodyError(400, "multiple Content-Length")
    if te:
        if te != "chunked":
            raise BodyError(501, f"unsupported Transfer-Encoding: {te[:40]}")
        chunks, total = [], 0
        while True:
            line = handler.rfile.readline(MAX_LINE + 1)
            if len(line) > MAX_LINE or not line.endswith(b"\n"):
                raise BodyError(400, "chunk-size line too long or truncated")
            size_s = line.split(b";")[0].strip()
            if not size_s or len(size_s) > 16 or any(c not in b"0123456789abcdefABCDEF" for c in size_s):
                raise BodyError(400, "malformed chunk size")
            size = int(size_s, 16)
            if size == 0:
                for _ in range(MAX_TRAILERS + 1):
                    tl = handler.rfile.readline(MAX_LINE + 1)
                    if len(tl) > MAX_LINE:
                        raise BodyError(400, "trailer line too long")
                    if tl in (b"\r\n", b"\n", b""):
                        break
                else:
                    raise BodyError(400, "too many trailer lines")
                break
            total += size
            if total > max_body:
                raise BodyError(413, f"body exceeds {max_body} bytes")
            data = handler.rfile.read(size)
            if len(data) != size:
                raise BodyError(400, "truncated chunk")
            chunks.append(data)
            if handler.rfile.readline(3) not in (b"\r\n", b"\n"):
                raise BodyError(400, "missing CRLF after chunk")
        return b"".join(chunks)
    if not cls:
        return None
    cl = cls[0].strip()
    if not cl.isdigit() or len(cl) > 15:
        raise BodyError(400, "invalid Content-Length")
    n = int(cl)
    if n > max_body:
        raise BodyError(413, f"body exceeds {max_body} bytes")
    data = handler.rfile.read(n) if n else b""
    if len(data) != n:
        raise BodyError(400, "truncated body")
    return data


def obs_headers(via, tls, http_ver, result, ms, scope, out) -> list[tuple[str, str]]:
    pinned = out.get("pinned")
    h = [("X-Sournois-Transport", via), ("X-Sournois-Http", http_ver),
         ("X-Sournois-Duration", f"{ms}ms"), ("X-Sournois-Scope", scope),
         ("X-Sournois-Result", result), ("X-Sournois-TLS", tls),
         ("X-Sournois-Hops", ",".join(str(x) for x in out.get("hops") or []) or "none"),
         ("X-Sournois-Pinned", ";".join(f"{k}={','.join(v)}" for k, v in pinned.items())
          if pinned else "no")]
    if out.get("redirectBlocked"):
        h.append(("X-Sournois-Redirect-Blocked", out["redirectBlocked"][:160]))
    if out.get("truncated"):
        h.append(("X-Sournois-Truncated", f"shown<{out.get('bodyLen', '?')}"))
    return h


def make_handler(bridge, guard, follow: bool = True):
    via = getattr(bridge, "transport_label", "MOBILE/OkHttp")
    tls = getattr(bridge, "tls_label", "app-network-stack")

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle_any(self):
            t0 = time.time()
            host_hdr = self.headers.get("Host", "")
            if len(self.headers.get_all("Host") or []) > 1:
                return self._refuse(400, "duplicate-host", t0, host_hdr)
            if not host_hdr or not normalize_host(host_hdr):
                return self._refuse(400, "missing-or-invalid-host", t0, host_hdr)

            target = self.path
            if target.lower().startswith(("http://", "https://")):
                sp = urlsplit(target)
                if normalize_host(sp.netloc) != normalize_host(host_hdr):
                    return self._refuse(400, "host-target-mismatch", t0, host_hdr)
                target = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")
            elif not target.startswith("/"):
                return self._refuse(400, "bad-request-target", t0, host_hdr)

            try:
                raw = _read_body(self)
            except BodyError as e:
                self.close_connection = True
                return self._refuse(e.status, f"bad-body: {e}", t0, host_hdr)
            except Exception as e:
                self.close_connection = True
                return self._refuse(400, f"bad-body: {e}", t0, host_hdr)
            body_b64 = base64.b64encode(raw).decode() if raw else None
            ctype = self.headers.get("Content-Type")
            header_list = [[k, v] for k, v in self.headers.items() if k.lower() not in DROP_REQ]
            url = f"https://{host_hdr}{target}"

            out = follow_redirects(bridge.send, guard, self.command, url, header_list,
                                   body_b64, ctype, follow=follow)
            ms = int((time.time() - t0) * 1000)

            if "refused" in out:
                v = out["refused"]
                return self._refuse(v.status, v.reason, t0, host_hdr)
            if out.get("error"):
                h = self._obs("-", "ERROR", ms, "ALLOWED", out)
                h.append(("X-Sournois-ErrorDetail", str(out["error"])[:160]))
                self._reply(502, [("Content-Type", "text/plain"), ("X-Sournois-Error", "1")] + h,
                            f"bridge error: {out['error']}\n".encode())
                self._log(url, "ERROR", ms, "-", out)
                return

            pairs = out.get("headerList")
            if pairs is None:
                pairs = list((out.get("headers") or {}).items())
            pairs = [(k, v) for k, v in pairs if k.lower() not in DROP_RESP]
            code = out.get("code") or 502
            http_ver = out.get("httpVersion", "?")
            pairs += self._obs(http_ver, "SUCCESS", ms, "ALLOWED", out)

            if "bodyB64" in out:
                b = base64.b64decode(out.get("bodyB64") or "")
            else:
                b = (out.get("body") or "").encode("utf-8", "replace")
            self._reply(code, pairs, b)
            print(f"{self.command} {url} -> {code} [{http_ver}] hops={out.get('hops')} {ms}ms"
                  + (f" REDIRECT-BLOCKED({out['redirectBlocked']})" if out.get("redirectBlocked") else ""),
                  file=sys.stderr)
            self._log(url, code, ms, http_ver, out)

        def _obs(self, http_ver, result, ms, scope, out):
            return obs_headers(via, tls, http_ver, result, ms, scope, out)

        def _refuse(self, status, reason, t0, host):
            ms = int((time.time() - t0) * 1000)
            body = f"Le Sournois refused: {reason}\n".encode()
            self._reply(status, [("Content-Type", "text/plain"),
                                 ("X-Sournois-Transport", via),
                                 ("X-Sournois-Scope", f"BLOCKED:{reason}"[:160]),
                                 ("X-Sournois-Result", "REFUSED"),
                                 ("X-Sournois-Duration", f"{ms}ms")], body)
            print(f"REFUSED {self.command} host={host!r} -> {status} ({reason})", file=sys.stderr)
            self._log(f"https://{host}{self.path}", status, ms, "-", {}, refused=reason)

        def _log(self, url, code, ms, http_ver, out, refused=None):
            bridge.log({"ts": time.strftime("%H:%M:%S"), "transport": via,
                        "method": self.command, "url": url, "code": code, "http": http_ver,
                        "ms": ms, "scope": f"BLOCKED:{refused}" if refused else "ALLOWED",
                        "hops": out.get("hops"), "pinned": out.get("pinned"),
                        "redirectBlocked": out.get("redirectBlocked"),
                        "error": out.get("error")})

        def _reply(self, code, pairs, body):
            self.send_response(code)
            for k, v in pairs:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_CONNECT(self):
            self._reply(501, [("Content-Type", "text/plain")],
                        b"Le Sournois bridge is a direct-target endpoint, not a CONNECT proxy.\n"
                        b"Burp Repeater: target 127.0.0.1:<port>, HTTPS off, keep the real Host header.\n")

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = handle_any

        def log_message(self, *a):
            pass

    return H


def serve(args):
    cfg = load_config(args.config)
    try:
        cfg.require_authorized()
    except ConfigError as e:
        print(e, file=sys.stderr)
        return 2
    guard = cfg.guard()
    if args.domain:
        v = guard.check(args.domain, count=False)
        if not v:
            print(f"refusing: {args.domain} -> {v.reason}", file=sys.stderr)
            return 2

    log_path = None
    if cfg.context_store:
        log_dir = Path(cfg.context_store).parent
        from .security import ensure_private_dir
        ensure_private_dir(log_dir)
        log_path = str(log_dir / "bridge_traffic.jsonl")

    bridge = AppBridge(package=args.package, device_id=args.device, domain=args.domain or "*",
                       log_path=log_path, mode=args.mode, attach=getattr(args, "attach", False))
    follow = (args.mode == "clean") and not getattr(args, "no_follow", False)
    handler = make_handler(bridge, guard, follow=follow)
    addr = (args.bind, args.port)
    try:
        server = ThreadingHTTPServer(addr, handler)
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
        print(f"refusing: could not start the app bridge — {e}", file=sys.stderr)
        return 2

    print(f"\n[le-sournois] mobile bridge on http://{addr[0]}:{addr[1]}", file=sys.stderr)
    print(f"  Burp Repeater: target {addr[0]}:{addr[1]}, HTTPS OFF, keep the real Host header", file=sys.stderr)
    host_hint = args.domain or "<target-host>"
    print(f"  curl: curl http://{addr[0]}:{addr[1]}/<path> -H 'Host: {host_hint}'", file=sys.stderr)
    print(f"  mode={args.mode} follow-redirects={follow} internal-IPs={'allowed' if cfg.allow_internal else 'blocked'}"
          f" | Ctrl-C to stop\n", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        bridge.stop()
    return 0
