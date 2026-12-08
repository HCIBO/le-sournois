from __future__ import annotations

import asyncio
import shutil
import socket
import subprocess
import threading
import time

import pytest

pytest.importorskip("mitmproxy")

from sournois.config import Scope
from sournois.security import ScopeGuard
from sournois import upstream as U

PUBLIC = "93.184.216.34"
IN = "api.target.test"
OOS = "evil.example.test"

pytestmark = pytest.mark.skipif(shutil.which("curl") is None, reason="curl not installed")


class FakeTransport:
    transport_label, tls_label = "TEST/fake", "test-stack"

    def __init__(self):
        self.seen = []

    def send(self, method, url, hdrs, body_b64, ctype, pins=None):
        self.seen.append({"method": method, "url": url, "hdrs": hdrs, "body": body_b64,
                          "ctype": ctype, "pins": pins})
        return {"code": 200, "httpVersion": "h2",
                "headerList": [["Content-Type", "text/plain"], ["Set-Cookie", "a=1"],
                               ["Set-Cookie", "b=2"]],
                "bodyB64": "aGVsbG8gZnJvbSB0aGUgYXBw"}

    def log(self, e):
        pass


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture
def proxy(tmp_path):
    from mitmproxy.tools.dump import DumpMaster
    transport = FakeTransport()
    guard = ScopeGuard(Scope(allow=["*.target.test"]), None,
                       resolver=lambda h: [PUBLIC] if h.endswith("target.test") else [])
    port = _free_port()
    box = {}

    def run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def main():
            m = DumpMaster(U.make_options("127.0.0.1", port, tmp_path / "mitm"),
                           with_termlog=False, with_dumper=False)
            U.harden_options(m.options)
            m.addons.add(U.TransportAddon(transport, guard, follow=True))
            box["m"], box["loop"] = m, loop
            await m.run()
        loop.run_until_complete(main())
        pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
        for t in pending:
            t.cancel()
        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.close()

    th = threading.Thread(target=run, daemon=True)
    th.start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            break
        except OSError:
            time.sleep(0.05)
    yield port, transport, box["m"]
    box["loop"].call_soon_threadsafe(box["m"].shutdown)
    th.join(timeout=5)


def curl(port, url, *extra):
    r = subprocess.run(["curl", "-sk", "-i", "--max-time", "10", "-x", f"http://127.0.0.1:{port}",
                        *extra, url], capture_output=True, text=True)
    return r.stdout


def real_response(out: str) -> str:
    if "Connection established" in out:
        return out.split("\n\n", 1)[-1] if "\n\n" in out else out.split("\r\n\r\n", 1)[-1]
    return out


def status_line(out: str) -> str:
    rr = real_response(out).lstrip()
    return rr.splitlines()[0] if rr.splitlines() else ""


def test_hardened_options_never_dial_target(proxy):
    _, _, m = proxy
    assert m.options.connection_strategy == "lazy"
    assert m.options.upstream_cert is False


def test_https_via_connect_goes_through_transport(proxy):
    port, t, _ = proxy
    out = curl(port, f"https://{IN}/v1/items?id=7", "--http1.1", "-H", "X-Test: 1")
    assert status_line(out).startswith("HTTP/1.1 200") and "hello from the app" in out
    assert t.seen and t.seen[0]["url"] == f"https://{IN}/v1/items?id=7"
    assert ["X-Test", "1"] in [[k, v] for k, v in t.seen[0]["hdrs"]]
    assert t.seen[0]["pins"] == {IN: [PUBLIC]}
    assert "X-Sournois-Transport: TEST/fake" in out and "X-Sournois-Pinned: api.target.test=" in out
    assert out.count("Set-Cookie:") == 2


def test_http2_client_leg(proxy):
    port, t, _ = proxy
    out = curl(port, f"https://{IN}/h2", "--http2")
    assert status_line(out).startswith("HTTP/2 200") and "hello from the app" in out
    assert t.seen[-1]["url"] == f"https://{IN}/h2"


def test_post_body_preserved(proxy):
    port, t, _ = proxy
    curl(port, f"https://{IN}/login", "--http1.1", "-H", "Content-Type: application/json",
         "--data", '{"u":"a","p":"b"}')
    import base64
    s = t.seen[-1]
    assert s["method"] == "POST" and base64.b64decode(s["body"]) == b'{"u":"a","p":"b"}'
    assert s["ctype"] == "application/json"


def test_plain_http_absolute_form(proxy):
    port, t, _ = proxy
    out = curl(port, f"http://{IN}/plain")
    assert status_line(out).startswith("HTTP/1.1 200")
    assert t.seen[-1]["url"] == f"http://{IN}/plain"


def test_out_of_scope_connect_refused_and_never_sent(proxy):
    port, t, _ = proxy
    out = curl(port, f"https://{OOS}/x", "--http1.1", "-v")
    assert not t.seen
    assert "451" in out or "451" in subprocess.run(
        ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_connect}", "--max-time", "10",
         "-x", f"http://127.0.0.1:{port}", f"https://{OOS}/x"], capture_output=True, text=True).stdout


def test_out_of_scope_plain_http_refused(proxy):
    port, t, _ = proxy
    out = curl(port, f"http://{OOS}/x")
    assert status_line(out).startswith("HTTP/1.1 451") and not t.seen


def test_host_header_mismatch_refused(proxy):
    port, t, _ = proxy
    out = curl(port, f"http://{IN}/x", "-H", f"Host: {OOS}")
    assert status_line(out).startswith("HTTP/1.1 400") and not t.seen


def test_burp_config_only_in_scope_rules():
    cfg = U.burp_upstream_config(["*.example.com", "*.example.net"], "127.0.0.1", 8899)
    servers = cfg["user_options"]["connections"]["upstream_proxy"]["servers"]
    assert [s["destination_host"] for s in servers] == ["*.example.com", "*.example.net"]
    assert all(s["enabled"] and s["proxy_host"] == "127.0.0.1" and s["proxy_port"] == 8899
               for s in servers)


def test_port_in_use_detects_busy_and_free():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    try:
        assert U.port_in_use("127.0.0.1", port)
    finally:
        s.close()
    assert U.port_in_use("127.0.0.1", port) is None


def test_ready_banner_printed_once_in_running(capsys):
    addon = U.TransportAddon(FakeTransport(), None, follow=True, ready_msg="READY-LINE")
    addon.running()
    addon.running()
    assert capsys.readouterr().err.count("READY-LINE") == 1


def test_bridge_stop_is_safe_noop_when_not_started():
    from sournois.bridge import AppBridge
    AppBridge(package="x", device_id=None, domain="x", mode="clean", attach=False).stop()


class _FakeBridge:
    instances = []

    def __init__(self, **kw):
        self.started = self.stopped = False
        _FakeBridge.instances.append(self)

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True


def _upstream_args(tmp_path, port):
    import argparse
    cfg = tmp_path / "scope.yaml"
    cfg.write_text('authorized: true\nengagement: "test"\nscope:\n  allow: []\n'
                   f'context_store: "{tmp_path}/state/jar.json"\n')
    return argparse.Namespace(config=str(cfg), domain=PUBLIC, package="x", device=None,
                              mode="clean", attach=False, no_follow=False, burp_host=None,
                              bind="127.0.0.1", port=port)


def test_busy_port_refuses_before_spawning_app(tmp_path, monkeypatch):
    monkeypatch.setattr(U, "AppBridge", _FakeBridge)
    monkeypatch.setattr(U, "DEFAULT_CONFDIR", tmp_path / "mitm")
    _FakeBridge.instances.clear()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    try:
        assert U.serve_upstream(_upstream_args(tmp_path, s.getsockname()[1])) == 2
    finally:
        s.close()
    assert _FakeBridge.instances == []


def test_proxy_start_failure_cleans_up_app(tmp_path, monkeypatch):
    monkeypatch.setattr(U, "AppBridge", _FakeBridge)
    monkeypatch.setattr(U, "DEFAULT_CONFDIR", tmp_path / "mitm")
    monkeypatch.setattr(U, "port_in_use", lambda b, p: None)
    _FakeBridge.instances.clear()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    try:
        assert U.serve_upstream(_upstream_args(tmp_path, s.getsockname()[1])) == 2
    finally:
        s.close()
    (b,) = _FakeBridge.instances
    assert b.started and b.stopped


def test_direct_bridge_busy_port_refuses_before_spawning_app(tmp_path, monkeypatch):
    from sournois import bridge as B
    monkeypatch.setattr(B, "AppBridge", _FakeBridge)
    _FakeBridge.instances.clear()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    try:
        assert B.serve(_upstream_args(tmp_path, s.getsockname()[1])) == 2
    finally:
        s.close()
    assert all(not b.started for b in _FakeBridge.instances)


def test_browser_bridge_busy_port_refuses_before_launching(tmp_path, monkeypatch):
    from sournois import browser_bridge as BB
    monkeypatch.setattr(BB, "BrowserBridge", _FakeBridge)
    _FakeBridge.instances.clear()
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    args = _upstream_args(tmp_path, s.getsockname()[1])
    args.headful = False
    try:
        assert BB.serve_browser(args) == 2
    finally:
        s.close()
    assert all(not b.started for b in _FakeBridge.instances)
