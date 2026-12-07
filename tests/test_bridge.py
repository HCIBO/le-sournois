from __future__ import annotations

import base64
import os
import time

import pytest

from sournois.bridge import AppBridge


class _FakeExports:
    def __init__(self, behavior):
        self.behavior = behavior
        self.calls = 0

    def req(self, method, url, header_list, body_b64, ctype, mode, pins=None):
        self.calls += 1
        if self.behavior == "hang":
            time.sleep(5)
            return {"code": 200}
        if self.behavior == "raise":
            raise RuntimeError("frida boom")
        return {"code": 200, "headers": {}, "httpVersion": "h2",
                "bodyB64": base64.b64encode(
                    f"{method}|{header_list}|{body_b64}".encode()).decode()}


class _FakeScript:
    def __init__(self, behavior):
        self.exports_sync = _FakeExports(behavior)


def _bridge(behavior):
    b = AppBridge(package="x", device_id=None, domain="example.com")
    b._script = _FakeScript(behavior)
    return b


def test_rpc_timeout_returns_error_and_marks_stale():
    b = _bridge("hang")
    out = b.send("GET", "https://example.com/", [], None, None, timeout=0.5)
    assert "error" in out and "timeout" in out["error"].lower()
    assert b._script is None

def test_rpc_exception_recovers():
    b = _bridge("raise")
    out = b.send("GET", "https://example.com/", [], None, None, timeout=5)
    assert "error" in out and "boom" in out["error"]
    assert b._script is None

def test_rpc_passes_headers_and_body_through():
    b = _bridge("echo")
    body_b64 = base64.b64encode(b"\x00\x01binary\xff").decode()
    out = b.send("POST", "https://example.com/x",
                 [["X-A", "1"], ["X-A", "2"], ["Content-Type", "application/json"]],
                 body_b64, "application/json", timeout=5)
    echoed = base64.b64decode(out["bodyB64"]).decode()
    assert echoed.startswith("POST|")
    assert "['X-A', '1']" in echoed and "['X-A', '2']" in echoed
    assert body_b64 in echoed


_DEV = os.environ.get("LESOURNOIS_DEVICE")
_PKG = os.environ.get("LESOURNOIS_PACKAGE")
_HOST = os.environ.get("LESOURNOIS_HOST")
_PATH = os.environ.get("LESOURNOIS_PATH", "/")
_OTHER = os.environ.get("LESOURNOIS_UNPINNED_HOST", "example.org")
_EXPECT = int(os.environ.get("LESOURNOIS_EXPECT", "200"))
_ON = bool(_DEV and _PKG and _HOST)
_SKIP = "set LESOURNOIS_DEVICE, LESOURNOIS_PACKAGE and LESOURNOIS_HOST to run device integration"


@pytest.mark.skipif(not _ON, reason=_SKIP)
def test_device_real_transport():
    b = AppBridge(package=_PKG, device_id=_DEV,
                  domain=_HOST, mode="clean")
    b.start()
    try:
        from sournois.bridge import follow_redirects
        from sournois.config import Scope, RateLimiter
        from sournois.security import ScopeGuard
        guard = ScopeGuard(Scope(allow=[_HOST]), RateLimiter())
        out = follow_redirects(b.send, guard, "GET", f"https://{_HOST}{_PATH}",
                               [["Accept", "application/json"]], None, None)
        assert not out.get("error"), out.get("error")
        assert out["code"] == _EXPECT, out["code"]
        assert out.get("httpVersion") in ("h2", "http/1.1")
    finally:
        pass


@pytest.mark.skipif(not _ON, reason=_SKIP)
def test_device_dns_pins_are_obeyed_and_fail_closed():
    b = AppBridge(package=_PKG, device_id=_DEV,
                  domain=_HOST, mode="clean")
    b.start()
    url = f"https://{_HOST}{_PATH}"
    b.evict()
    out = b.send("GET", url, [], None, None,
                 pins={_HOST: ["192.0.2.1"]}, timeout=30)
    assert out.get("error") and "192.0.2.1" in out["error"], out
    out = b.send("GET", f"https://{_OTHER}/", [], None, None, pins={}, timeout=30)
    assert out.get("error") and "fail-closed" in out["error"], out


@pytest.mark.skipif(not _ON, reason=_SKIP)
def test_device_pins_are_per_request_and_concurrency_safe():
    from concurrent.futures import ThreadPoolExecutor
    from sournois.security import system_resolve
    host = _HOST
    url = f"https://{host}{_PATH}"
    good = {host: system_resolve(host)}
    b = AppBridge(package=_PKG, device_id=_DEV, domain=host, mode="clean")
    b.start()
    assert b.send("GET", url, [], None, None, pins=good, timeout=30).get("code") == _EXPECT
    b.evict()
    out = b.send("GET", url, [], None, None, pins={}, timeout=30)
    assert out.get("error") and "fail-closed" in out["error"], out
    with ThreadPoolExecutor(max_workers=4) as ex:
        res = list(ex.map(lambda _: b.send("GET", url, [], None, None, pins=good, timeout=40), range(4)))
    assert all(r.get("code") == _EXPECT for r in res), [r.get("code") or r.get("error") for r in res]


@pytest.mark.skipif(not _ON, reason=_SKIP)
def test_device_pin_lifecycle_probe_and_thread_assumption():
    from concurrent.futures import ThreadPoolExecutor
    from sournois.security import system_resolve
    host = _HOST
    b = AppBridge(package=_PKG, device_id=_DEV, domain=host, mode="clean")
    b.start()
    r = b.pin_probe(host, "192.0.2.7", _OTHER)
    assert r.get("sameThreadPinned") == "192.0.2.7", r
    assert "fail-closed" in r.get("sameThreadUnpinned", ""), r
    assert r.get("mainThreadPinned") == "192.0.2.7", r
    assert r.get("mainThreadTid") != r.get("callerTid"), r
    assert r.get("inflightAfter") == 0, r

    base = b.pin_stats()
    good = {host: system_resolve(host)}
    url = f"https://{host}{_PATH}"
    for _ in range(3):
        b.evict()
        with ThreadPoolExecutor(max_workers=3) as ex:
            res = list(ex.map(lambda _: b.send("GET", url, [], None, None, pins=good, timeout=40), range(3)))
        assert all(x.get("code") == _EXPECT for x in res), [x.get("code") or x.get("error") for x in res]
    s = b.pin_stats()
    assert s["onThread"] > base["onThread"], s
    assert s["offThread"] == base["offThread"], s
    assert s["inflight"] == 0, s
    print("PIN_STATS", s)
