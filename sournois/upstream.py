from __future__ import annotations

import asyncio
import base64
import json
import logging
import socket
import sys
import time
from pathlib import Path

from .bridge import AppBridge, DROP_REQ, DROP_RESP, MAX_BODY, follow_redirects, obs_headers
from .config import ConfigError, load_config
from .security import ensure_private_dir, normalize_host

DEFAULT_CONFDIR = Path.home() / ".le-sournois" / "mitm"


def _text_response(status: int, text: str, headers: list[tuple[str, str]]):
    from mitmproxy import http
    return http.Response.make(status, text.encode(), [(k.encode(), v.encode()) for k, v in
                                                      [("Content-Type", "text/plain")] + headers])


class TransportAddon:
    def __init__(self, bridge, guard, follow: bool = True, ready_msg: str | None = None):
        self.bridge = bridge
        self.guard = guard
        self.follow = follow
        self.ready_msg = ready_msg
        self.via = getattr(bridge, "transport_label", "MOBILE/OkHttp")
        self.tls = getattr(bridge, "tls_label", "app-network-stack")

    def running(self) -> None:
        if self.ready_msg:
            print(self.ready_msg, file=sys.stderr)
            self.ready_msg = None

    def _refuse(self, flow, status: int, reason: str, t0: float) -> None:
        ms = int((time.time() - t0) * 1000)
        flow.response = _text_response(status, f"Le Sournois refused: {reason}\n", [
            ("X-Sournois-Transport", self.via),
            ("X-Sournois-Scope", f"BLOCKED:{reason}"[:160]),
            ("X-Sournois-Result", "REFUSED"),
            ("X-Sournois-Duration", f"{ms}ms")])
        print(f"REFUSED {flow.request.method} host={flow.request.host!r} -> {status} ({reason})",
              file=sys.stderr)
        self._log(flow.request.method, flow.request.pretty_url, status, ms, "-", {}, refused=reason)

    def _log(self, method, url, code, ms, http_ver, out, refused=None):
        self.bridge.log({"ts": time.strftime("%H:%M:%S"), "transport": self.via, "front": "upstream",
                         "method": method, "url": url, "code": code, "http": http_ver, "ms": ms,
                         "scope": f"BLOCKED:{refused}" if refused else "ALLOWED",
                         "hops": out.get("hops"), "pinned": out.get("pinned"),
                         "redirectBlocked": out.get("redirectBlocked"), "error": out.get("error")})

    def http_connect(self, flow) -> None:
        v = self.guard.check(flow.request.host, count=False)
        if not v:
            self._refuse(flow, v.status, v.reason, time.time())

    async def request(self, flow) -> None:
        t0 = time.time()
        req = flow.request
        host = req.host
        hdr = req.host_header
        if hdr and normalize_host(hdr) != normalize_host(host):
            return self._refuse(flow, 400, "host-target-mismatch", t0)
        if not normalize_host(host):
            return self._refuse(flow, 400, "missing-or-invalid-host", t0)

        raw = req.raw_content or b""
        if len(raw) > MAX_BODY:
            return self._refuse(flow, 413, f"bad-body: body exceeds {MAX_BODY} bytes", t0)
        body_b64 = base64.b64encode(raw).decode() if raw else None
        ctype = req.headers.get("content-type")
        header_list = [[k.decode("latin-1"), v.decode("latin-1")] for k, v in req.headers.fields
                       if k.decode("latin-1").lower() not in DROP_REQ]
        netloc = hdr or (host if req.port in (80, 443) else f"{host}:{req.port}")
        url = f"{req.scheme}://{netloc}{req.path}"

        out = await asyncio.to_thread(follow_redirects, self.bridge.send, self.guard, req.method,
                                      url, header_list, body_b64, ctype, follow=self.follow)
        ms = int((time.time() - t0) * 1000)

        if "refused" in out:
            v = out["refused"]
            return self._refuse(flow, v.status, v.reason, t0)
        if out.get("error"):
            h = obs_headers(self.via, self.tls, "-", "ERROR", ms, "ALLOWED", out)
            h += [("X-Sournois-Error", "1"), ("X-Sournois-ErrorDetail", str(out["error"])[:160])]
            flow.response = _text_response(502, f"bridge error: {out['error']}\n", h)
            print(f"{req.method} {url} -> ERROR {out['error']}", file=sys.stderr)
            self._log(req.method, url, "ERROR", ms, "-", out)
            return

        from mitmproxy import http
        pairs = out.get("headerList")
        if pairs is None:
            pairs = list((out.get("headers") or {}).items())
        pairs = [(k, v) for k, v in pairs if k.lower() not in DROP_RESP]
        http_ver = out.get("httpVersion", "?")
        pairs += obs_headers(self.via, self.tls, http_ver, "SUCCESS", ms, "ALLOWED", out)
        body = base64.b64decode(out.get("bodyB64") or "") if "bodyB64" in out \
            else (out.get("body") or "").encode("utf-8", "replace")
        flow.response = http.Response.make(out.get("code") or 502, body,
                                           [(k.encode("latin-1", "replace"), v.encode("latin-1", "replace"))
                                            for k, v in pairs])
        print(f"{req.method} {url} -> {out.get('code')} [{http_ver}] hops={out.get('hops')} {ms}ms"
              + (f" REDIRECT-BLOCKED({out['redirectBlocked']})" if out.get("redirectBlocked") else ""),
              file=sys.stderr)
        self._log(req.method, url, out.get("code"), ms, http_ver, out)


def burp_upstream_config(allow: list[str], host: str, port: int) -> dict:
    patterns = allow if (allow and "*" not in allow) else ["*"]
    return {"user_options": {"connections": {"upstream_proxy": {"servers": [
        {"destination_host": p, "enabled": True, "proxy_host": host, "proxy_port": port}
        for p in patterns]}}}}


def write_burp_config(cfg, host: str, port: int, path: Path) -> Path:
    ensure_private_dir(path.parent)
    path.write_text(json.dumps(burp_upstream_config(cfg.scope.allow, host, port), indent=2))
    return path


def make_options(bind: str, port: int, confdir: Path):
    from mitmproxy.options import Options
    return Options(listen_host=bind, listen_port=port, confdir=str(confdir))


def harden_options(opts) -> None:
    opts.update(connection_strategy="lazy", upstream_cert=False, body_size_limit="32m")


def port_in_use(bind: str, port: int) -> str | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((bind, port))
        return None
    except OSError as e:
        return str(e)
    finally:
        s.close()


async def _run(bridge, guard, follow, bind, port, confdir, ready_msg=None):
    from mitmproxy.tools.dump import DumpMaster
    m = DumpMaster(make_options(bind, port, confdir), with_termlog=False, with_dumper=False)
    harden_options(m.options)
    m.addons.add(TransportAddon(bridge, guard, follow, ready_msg=ready_msg))
    handler = logging.StreamHandler(sys.stderr)
    handler.setLevel(logging.ERROR)
    logging.getLogger("mitmproxy").addHandler(handler)
    try:
        await m.run()
    finally:
        logging.getLogger("mitmproxy").removeHandler(handler)


def serve_upstream(args) -> int:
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

    bind_err = port_in_use(args.bind, args.port)
    if bind_err:
        print(f"refusing: cannot listen on {args.bind}:{args.port} — {bind_err}", file=sys.stderr)
        print("  the port is already in use. Stop the other instance "
              "(e.g. a previous bridge), or pass --port <n>.", file=sys.stderr)
        return 2

    state_dir = Path(cfg.context_store).parent if cfg.context_store else Path(".sournois")
    ensure_private_dir(state_dir)
    log_path = str(state_dir / "bridge_traffic.jsonl")
    confdir = DEFAULT_CONFDIR
    ensure_private_dir(confdir)

    follow = (args.mode == "clean") and not getattr(args, "no_follow", False)
    burp_host = getattr(args, "burp_host", None) or "127.0.0.1"
    burp_file = write_burp_config(cfg, burp_host, args.port, state_dir / "burp-upstream.json")

    bridge = AppBridge(package=args.package, device_id=args.device, domain=args.domain or "*",
                       log_path=log_path, mode=args.mode, attach=getattr(args, "attach", False))

    lines = [f"\n[le-sournois] upstream proxy on {args.bind}:{args.port}  (mode={args.mode}, "
             f"follow-redirects={follow})",
             "  Burp: Settings > Network > Connections > Upstream proxy servers > Add"]
    patterns = cfg.scope.allow if not cfg.scope.unrestricted() else ["*  (all app traffic — no scope list)"]
    for p in patterns:
        lines.append(f"      destination host: {p:40}  proxy: {burp_host}:{args.port}")
    lines.append(f"  or import: Settings > (top) User settings > Import  <- {burp_file.resolve()}")
    lines.append("  then use Burp normally: Proxy / Repeater / Intruder. Ctrl-C to stop.\n")
    ready_msg = "\n".join(lines)

    try:
        bridge.start()
    except Exception as e:
        print(f"refusing: could not start the app bridge — {e}", file=sys.stderr)
        bridge.stop()
        return 2

    try:
        asyncio.run(_run(bridge, guard, follow, args.bind, args.port, confdir, ready_msg=ready_msg))
    except KeyboardInterrupt:
        pass
    except SystemExit:
        print(f"refusing: the upstream proxy could not start on {args.bind}:{args.port} "
              "(see the error above). If the port is busy, pass --port <n>.", file=sys.stderr)
        return 2
    finally:
        bridge.stop()
    return 0
