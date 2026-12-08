from __future__ import annotations

import os
import threading
from pathlib import Path

from ..context import TrustedContext
from .. import device as D
from .base import Acquirer, AcquireError

ROOT = Path(__file__).resolve().parent.parent.parent
AGENT_DIR = ROOT / "agent"
CACHE = Path(os.environ.get("SOURNOIS_CACHE", Path.home() / ".cache" / "le-sournois"))

_DROP = {"host", "content-length", "user-agent", "cookie", "connection", "accept-encoding"}


def _agent_key(src: Path) -> str:
    import hashlib
    import frida
    h = hashlib.sha256()
    for f in (src, AGENT_DIR / "package.json", AGENT_DIR / "package-lock.json"):
        if f.exists():
            h.update(f.read_bytes())
    h.update(frida.__version__.encode())
    return h.hexdigest()[:16]


def build_agent(force: bool = False) -> str:
    import frida
    src = AGENT_DIR / "src" / "harvest.js"
    if not (AGENT_DIR / "node_modules" / "frida-java-bridge").exists():
        raise AcquireError(f"run ./install.sh (or `npm install` in {AGENT_DIR}) first")
    out = CACHE / f"harvest-{_agent_key(src)}.bundle.js"
    CACHE.mkdir(parents=True, exist_ok=True)
    if not force and out.exists():
        return out.read_text()
    diags = []
    c = frida.Compiler()
    c.on("diagnostics", lambda d: diags.append(d))
    bundle = c.build(str(src), project_root=str(AGENT_DIR))
    if any(x.get("category") == "error" for d in diags for x in (d if isinstance(d, list) else [d])):
        raise AcquireError(f"agent build failed: {diags}")
    out.write_text(bundle)
    return bundle


def context_from_capture(domain: str, package: str, captured: dict) -> TrustedContext:
    headers = dict(captured.get("headers") or {})
    lower = {k.lower(): k for k in headers}
    cookie_hdr = headers.get(lower["cookie"], "") if "cookie" in lower else ""
    ua = headers.get(lower["user-agent"], "") if "user-agent" in lower else ""
    cookies: dict[str, str] = {}
    for part in cookie_hdr.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            cookies[k.strip()] = v.strip()
    extra = {k: v for k, v in headers.items() if k.lower() not in _DROP}
    return TrustedContext(domain=domain, cookies=cookies, user_agent=ua, headers=extra,
                          source=f"mobile:{package}", ttl_seconds=1200.0)


def _resolve_pid(dev, package: str):
    try:
        for app in dev.enumerate_applications():
            if app.identifier == package and app.pid:
                return app.pid
    except Exception:
        pass
    return package


class MobileAcquirer(Acquirer):
    def __init__(self, package: str, device_id: str | None = None, timeout: float = 60.0):
        self.package = package
        self.device_id = device_id
        self.timeout = timeout

    def acquire(self, domain: str, url: str | None = None) -> TrustedContext:
        bundle = build_agent()
        dev = D.get_frida_device(self.device_id)
        target = _resolve_pid(dev, self.package)
        try:
            session = dev.attach(target)
        except Exception as e:
            raise AcquireError(f"could not attach to {self.package} — launch the app first ({e})") from e

        captured: dict = {}
        done = threading.Event()

        def on_message(message, data):
            if message.get("type") == "error":
                print(f"[agent error] {message.get('description')}")
                return
            p = message.get("payload") or {}
            if p.get("type") == "req" and not captured:
                captured.update(p)
                done.set()
            elif p.get("type") in ("info", "warn"):
                print(f"[agent {p['type']}] {p.get('msg')}")

        script = session.create_script(bundle)
        script.on("message", on_message)
        script.load()
        platform = script.exports_sync.arm(domain)
        print(f"[le-sournois] armed on {platform}; now use the app so it calls {domain} "
              f"(waiting {self.timeout:.0f}s)")
        got = done.wait(self.timeout)
        try:
            script.unload()
            session.detach()
        except Exception:
            pass
        if not got:
            raise AcquireError(f"no request to {domain} seen in {self.timeout:.0f}s")
        return context_from_capture(domain, self.package, captured)
