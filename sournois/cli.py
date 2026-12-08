from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import __version__
from .config import load_config, ConfigError
from .context import ContextStore
from .acquire.base import AcquireError, friendly_error
from . import device as D


def _store(cfg) -> ContextStore:
    return ContextStore(cfg.context_store or None)


def cmd_devices(args) -> int:
    devs = D.list_devices()
    if not devs:
        if shutil.which("adb") is None:
            print("no devices: adb is not installed or not on PATH "
                  "(Debian/Kali/Ubuntu: sudo apt install adb; macOS: brew install --cask android-platform-tools)")
        else:
            print("no devices: start the emulator or connect and authorize the phone, then check `adb devices`")
        return 1
    for d in devs:
        print(d)
    return 0


def cmd_acquire(args) -> int:
    cfg = load_config(args.config)
    cfg.require_authorized()
    if not cfg.scope.allows(args.domain):
        print(f"refusing: {args.domain} is not in scope.allow of {args.config}", file=sys.stderr)
        return 2
    if args.kind == "browser":
        from .acquire.browser import BrowserAcquirer
        acq = BrowserAcquirer(headless=args.headless)
        ctx = acq.acquire(args.domain, url=args.url)
    else:
        from .acquire.mobile import MobileAcquirer
        acq = MobileAcquirer(package=args.package, device_id=args.device)
        ctx = acq.acquire(args.domain, url=args.url)
    store = _store(cfg)
    store.add(ctx)
    print(f"acquired {args.domain} via {ctx.source}: {len(ctx.cookies)} cookies "
          f"(vendor={ctx.vendor or '?'}, ttl={ctx.ttl_seconds:.0f}s)")
    print("  cookies:", ", ".join(ctx.cookies) or "(none)")
    if not cfg.context_store:
        print("  note: context_store not set in config — not persisted", file=sys.stderr)
    return 0


def cmd_contexts(args) -> int:
    cfg = load_config(args.config)
    store = _store(cfg)
    now = time.time()
    rows = store.all()
    if not rows:
        print("jar empty")
        return 0
    for c in rows:
        state = "EXPIRED" if c.expired(now) else f"{c.ttl_seconds - c.age(now):.0f}s left"
        print(f"{c.domain:35} {c.source:18} {len(c.cookies):3} cookies  {c.vendor or '?':10} {state}")
    return 0


def cmd_proxy(args) -> int:
    cfg = load_config(args.config)
    try:
        cfg.require_authorized()
    except ConfigError as e:
        print(e, file=sys.stderr)
        return 2
    addon = Path(__file__).resolve().parent / "proxy.py"
    env = dict(os.environ, SOURNOIS_CONFIG=str(Path(args.config).resolve()))
    local = Path(sys.executable).parent / "mitmdump"
    mitmdump = str(local) if local.exists() else shutil.which("mitmdump")
    if not mitmdump:
        print("mitmdump not found; run ./install.sh again", file=sys.stderr)
        return 2
    cmd = [mitmdump, "-s", str(addon), "--listen-port", str(args.port)]
    if args.extra:
        cmd += args.extra
    print(f"[le-sournois] upstream proxy on :{args.port} — point Burp/ZAP here. Ctrl-C to stop.")
    return subprocess.call(cmd, env=env)


def cmd_bridge(args) -> int:
    if args.via == "browser":
        if not args.domain:
            print("--via browser needs the site to open, e.g. "
                  "le-sournois bridge www.example.com -c scope.yaml --via browser", file=sys.stderr)
            return 2
        if args.upstream:
            print("--upstream is mobile-only for now (the browser transport is single-threaded); "
                  "use the direct bridge with --via browser", file=sys.stderr)
            return 2
        from .browser_bridge import serve_browser
        return serve_browser(args)
    if not args.package:
        print("mobile bridge needs --package (or use --via browser)", file=sys.stderr)
        return 2
    if args.upstream:
        from .upstream import serve_upstream
        return serve_upstream(args)
    from .bridge import serve
    return serve(args)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="le-sournois", description="trusted-client-context harness "
                                "for authorized penetration testing")
    p.add_argument("--version", action="version", version=f"le-sournois {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("devices", help="list devices").set_defaults(func=cmd_devices)

    a = sub.add_parser("acquire", help="acquire a trusted context")
    a.add_argument("kind", choices=["browser", "mobile"])
    a.add_argument("domain", help="host to acquire a context for")
    a.add_argument("--url", help="specific url to load/expect (default https://<domain>/)")
    a.add_argument("--headless", action="store_true", help="browser: run headless")
    a.add_argument("--package", help="mobile: app package / bundle id")
    a.add_argument("--device", help="mobile: device id (default first usb)")
    a.add_argument("-c", "--config", required=True, help="engagement config, e.g. scope.yaml")
    a.set_defaults(func=cmd_acquire)

    c = sub.add_parser("contexts", help="show the jar")
    c.add_argument("-c", "--config", required=True, help="engagement config, e.g. scope.yaml")
    c.set_defaults(func=cmd_contexts)

    pr = sub.add_parser("proxy", help="run the upstream proxy (cookie injection mode)")
    pr.add_argument("-c", "--config", required=True, help="engagement config, e.g. scope.yaml")
    pr.add_argument("--port", type=int, default=8888, help="listen port (default 8888)")
    pr.add_argument("extra", nargs="*", help="extra args passed to mitmdump")
    pr.set_defaults(func=cmd_proxy)

    br = sub.add_parser("bridge", help="transport mode — requests go through the real client")
    br.add_argument("domain", nargs="?", default=None,
                    help="optional for mobile: app host to show in the live log (default: all hosts); "
                         "required for --via browser: the site to open")
    br.add_argument("-c", "--config", required=True, help="engagement config, e.g. scope.yaml")
    br.add_argument("--via", choices=["mobile", "browser"], default="mobile",
                    help="mobile: through the app's OkHttp (needs --package); "
                         "browser: through a challenge-solved Chromium (web WAF)")
    br.add_argument("--package", help="mobile: app package / bundle id")
    br.add_argument("--device", help="mobile: device id (default first usb)")
    br.add_argument("--port", type=int, default=8899, help="listen port (default 8899)")
    br.add_argument("--bind", default="127.0.0.1",
                    help="listen address (default 127.0.0.1; keep it local unless you need remote access)")
    br.add_argument("--mode", choices=["clean", "app"], default="clean",
                    help="mobile: clean=fresh OkHttp client; app=app's own client (cookie jar)")
    br.add_argument("--attach", action="store_true",
                    help="mobile: attach to a running app instead of spawning it")
    br.add_argument("--no-follow", action="store_true",
                    help="never follow redirects (return raw 3xx); default: follow in clean mode, "
                         "every hop re-checked against scope")
    br.add_argument("--upstream", action="store_true",
                    help="mobile: listen as an UPSTREAM PROXY (set it once in Burp/ZAP; all in-scope "
                         "traffic then goes through the app). Writes a Burp import file.")
    br.add_argument("--burp-host", default=None,
                    help="with --upstream: proxy host written into the Burp import file "
                         "(default 127.0.0.1)")
    br.add_argument("--headful", action="store_true",
                    help="browser: show the browser window (helps with interactive challenges)")
    br.set_defaults(func=cmd_bridge)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "acquire" and args.kind == "mobile" and not args.package:
        print("mobile acquire needs --package", file=sys.stderr)
        return 2
    try:
        return args.func(args)
    except (ConfigError,) as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    except AcquireError as e:
        print(f"error: {friendly_error(e)}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
