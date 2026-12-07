from __future__ import annotations

import http.client
import os
import stat
import threading
from http.server import ThreadingHTTPServer

import pytest

from sournois.config import Scope, RateLimiter
from sournois.context import ContextStore, TrustedContext
from sournois.security import normalize_host, is_internal, ScopeGuard, append_private
from sournois.bridge import follow_redirects, make_handler

PUBLIC = "93.184.216.34"


def resolver_for(table):
    def r(host):
        if host not in table:
            raise OSError("NXDOMAIN")
        return table[host]
    return r


def guard(allow=("*.target.com", "target.com"), deny=(), table=None, rate=None, allow_internal=False):
    table = table if table is not None else {"target.com": [PUBLIC], "api.target.com": [PUBLIC],
                                             "www.target.com": [PUBLIC]}
    return ScopeGuard(Scope(allow=list(allow), deny=list(deny)), rate,
                      allow_internal=allow_internal, resolver=resolver_for(table))


@pytest.mark.parametrize("raw,expect", [
    ("API.Target.COM", "api.target.com"),
    ("api.target.com.", "api.target.com"),
    ("api.target.com:8443", "api.target.com"),
    ("[::1]", "::1"),
    ("[::1]:443", "::1"),
    ("[::ffff:127.0.0.1]", "127.0.0.1"),
    ("0x7f.1", "127.0.0.1"),
    ("2130706433", "127.0.0.1"),
    ("0177.0.0.1", "127.0.0.1"),
])
def test_normalize_host_canonical(raw, expect):
    assert normalize_host(raw) == expect

@pytest.mark.parametrize("raw", [
    "", "evil.com@target.com", "target.com/evil", "target.com\\evil", "tar get.com",
    "target.com%2eevil", "[::1", "target.com:abc", "a..target.com",
])
def test_normalize_host_rejects_garbage(raw):
    assert normalize_host(raw) == ""

def test_scope_deny_cannot_be_bypassed_by_case_dot_port():
    s = Scope(allow=["*.target.com"], deny=["admin.target.com"])
    for h in ("admin.target.com", "ADMIN.target.com", "admin.target.com.", "admin.target.com:443"):
        assert not s.allows(h), h
    assert s.allows("api.target.com")

def test_suffix_confusion_not_in_scope():
    g = guard()
    assert not g.check("eviltarget.com")
    assert not g.check("target.com.evil.net")


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "192.168.10.20", "172.16.0.1",
                                "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "fe80::1", "0.0.0.0"])
def test_internal_ips_detected(ip):
    assert is_internal(ip)

def test_public_ip_not_internal():
    assert not is_internal(PUBLIC)

def test_in_scope_name_resolving_to_internal_is_refused():
    g = guard(table={"api.target.com": ["10.0.0.5"]})
    v = g.check("api.target.com")
    assert not v and "internal" in v.reason and v.status == 451

def test_mixed_public_and_internal_records_refused():
    g = guard(table={"api.target.com": [PUBLIC, "127.0.0.1"]})
    assert not g.check("api.target.com")

def test_ip_literal_in_scope_pattern_still_blocked_if_internal():
    g = guard(allow=("*",), table={})
    for h in ("127.0.0.1", "[::ffff:127.0.0.1]", "0x7f.1", "2130706433", "[::1]"):
        v = g.check(h)
        assert not v and "internal" in v.reason, h

def test_allow_internal_opt_in_for_internal_engagements():
    g = guard(allow=("*.corp.local",), table={"app.corp.local": ["10.9.9.9"]}, allow_internal=True)
    assert g.check("app.corp.local")

def test_dns_failure_refused():
    assert not guard(table={}).check("api.target.com")

def test_guard_returns_pins():
    v = guard().check("api.target.com")
    assert v and v.ips == [PUBLIC] and v.host == "api.target.com"


class FakeHops:
    def __init__(self, chain):
        self.chain, self.calls = chain, []

    def __call__(self, method, url, hdrs, body, ctype, pins=None):
        self.calls.append({"method": method, "url": url, "hdrs": dict((k.lower(), v) for k, v in hdrs),
                           "body": body, "pins": pins})
        return self.chain[len(self.calls) - 1]

def redirect(code, loc, cookies=()):
    return {"code": code, "headerList": [["Location", loc]], "cookies": list(cookies), "bodyB64": ""}

OK = {"code": 200, "headerList": [], "bodyB64": ""}

def test_redirect_to_out_of_scope_host_not_followed():
    send = FakeHops([redirect(302, "https://evil.net/steal")])
    out = follow_redirects(send, guard(), "GET", "https://api.target.com/a", [], None, None)
    assert len(send.calls) == 1
    assert out["code"] == 302 and "out-of-scope" in out["redirectBlocked"]

@pytest.mark.parametrize("loc", ["//evil.net/x", "https://evil.net@api.target.com.evil.net/",
                                 "https://api.target.com:443@evil.net/", "http://127.0.0.1/admin",
                                 "https://[::ffff:7f00:1]/", "javascript:alert(1)", "file:///etc/passwd"])
def test_redirect_escape_variants_blocked(loc):
    send = FakeHops([redirect(302, loc), OK])
    out = follow_redirects(send, guard(), "GET", "https://api.target.com/a", [], None, None)
    assert len(send.calls) == 1, loc
    assert out.get("redirectBlocked"), loc

def test_redirect_to_internal_rebind_blocked():
    g = guard(table={"api.target.com": [PUBLIC], "www.target.com": ["10.0.0.1"]})
    send = FakeHops([redirect(302, "https://www.target.com/"), OK])
    out = follow_redirects(send, g, "GET", "https://api.target.com/", [], None, None)
    assert len(send.calls) == 1 and "internal" in out["redirectBlocked"]

def test_in_scope_redirect_followed_and_each_hop_pinned():
    send = FakeHops([redirect(302, "/next", cookies=["incap_ses=1"]), OK])
    out = follow_redirects(send, guard(), "GET", "https://api.target.com/a", [], None, None)
    assert out["code"] == 200 and out["hops"] == [302]
    assert send.calls[1]["url"] == "https://api.target.com/next"
    assert send.calls[1]["hdrs"]["cookie"] == "incap_ses=1"
    assert all(c["pins"] == {"api.target.com": [PUBLIC]} for c in send.calls)

def test_credentials_dropped_on_cross_host_redirect():
    send = FakeHops([redirect(302, "https://www.target.com/", cookies=["sid=api-only"]), OK])
    hdrs = [["Authorization", "Bearer SECRET"], ["Cookie", "session=SECRET"], ["X-Trace", "1"]]
    follow_redirects(send, guard(), "GET", "https://api.target.com/", hdrs, None, None)
    hop2 = send.calls[1]["hdrs"]
    assert "authorization" not in hop2 and "cookie" not in hop2
    assert hop2["x-trace"] == "1"

def test_post_303_becomes_get_without_body():
    send = FakeHops([redirect(303, "/done"), OK])
    follow_redirects(send, guard(), "POST", "https://api.target.com/f",
                     [["Content-Type", "application/json"]], "e30=", "application/json")
    assert send.calls[1]["method"] == "GET" and send.calls[1]["body"] is None

def test_redirect_loop_capped():
    send = FakeHops([redirect(302, "/loop")] * 10)
    out = follow_redirects(send, guard(), "GET", "https://api.target.com/loop", [], None, None, max_hops=3)
    assert len(send.calls) == 4 and out["redirectBlocked"] == "redirect-limit"

def test_no_follow_returns_raw_3xx():
    send = FakeHops([redirect(302, "/next"), OK])
    out = follow_redirects(send, guard(), "GET", "https://api.target.com/", [], None, None, follow=False)
    assert len(send.calls) == 1 and out["code"] == 302


def test_rate_limit_atomic_under_parallel_load():
    rl = RateLimiter(per_host_rps=5, global_rps=1000)
    results, barrier = [], threading.Barrier(50)

    def hit():
        barrier.wait()
        results.append(rl.allow("api.target.com"))

    ts = [threading.Thread(target=hit) for _ in range(50)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results.count(True) == 5

def test_rate_limit_shared_across_hosts_globally():
    rl = RateLimiter(per_host_rps=100, global_rps=3)
    g = guard(rate=rl)
    ok = [bool(g.check(h)) for h in ("api.target.com", "www.target.com", "target.com", "api.target.com")]
    assert ok == [True, True, True, False]

def test_refused_requests_do_not_consume_rate_budget():
    rl = RateLimiter(per_host_rps=1, global_rps=100)
    g = guard(rate=rl)
    for _ in range(5):
        assert not g.check("evil.net")
    assert g.check("api.target.com")


class Echo:
    transport_label, tls_label = "TEST", "test"

    def __init__(self):
        self.seen = []

    def send(self, method, url, hdrs, body, ctype, pins=None):
        self.seen.append((method, url, body))
        return {"code": 200, "headerList": [["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"]],
                "bodyB64": "", "httpVersion": "h2"}

    def log(self, e):
        pass


@pytest.fixture
def server():
    bridge = Echo()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(bridge, guard()))
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield srv.server_address[1], bridge
    srv.shutdown()

def raw(port, data: bytes) -> tuple[int, bytes]:
    import socket
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(data)
    buf = b""
    s.settimeout(3)
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            if b"\r\n\r\n" in buf:
                head, _, rest = buf.partition(b"\r\n\r\n")
                cl = [l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")]
                if cl and len(rest) >= int(cl[0].split(b":")[1]):
                    break
    except Exception:
        pass
    s.close()
    return int(buf.split(b" ")[1]), buf

def test_handler_out_of_scope_451(server):
    port, b = server
    code, _ = raw(port, b"GET / HTTP/1.1\r\nHost: evil.net\r\nContent-Length: 0\r\n\r\n")
    assert code == 451 and not b.seen

def test_handler_absolute_form_mismatch_400(server):
    port, b = server
    code, _ = raw(port, b"GET https://evil.net/x HTTP/1.1\r\nHost: api.target.com\r\nContent-Length: 0\r\n\r\n")
    assert code == 400 and not b.seen

def test_handler_duplicate_host_400(server):
    port, b = server
    code, _ = raw(port, b"GET / HTTP/1.1\r\nHost: api.target.com\r\nHost: evil.net\r\nContent-Length: 0\r\n\r\n")
    assert code == 400 and not b.seen

def test_handler_cl_and_te_together_400(server):
    port, b = server
    code, _ = raw(port, b"POST / HTTP/1.1\r\nHost: api.target.com\r\nContent-Length: 4\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
    assert code == 400 and not b.seen

def test_handler_chunked_body_decoded(server):
    port, b = server
    code, _ = raw(port, b"POST /x HTTP/1.1\r\nHost: api.target.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                        b"4\r\nab\x00c\r\n3\r\ndef\r\n0\r\n\r\n")
    import base64
    assert code == 200 and base64.b64decode(b.seen[0][2]) == b"ab\x00cdef"

def test_handler_preserves_duplicate_set_cookie(server):
    port, _ = server
    code, resp = raw(port, b"GET / HTTP/1.1\r\nHost: api.target.com\r\nContent-Length: 0\r\n\r\n")
    assert code == 200 and resp.count(b"Set-Cookie:") == 2

def test_handler_connect_refused_clearly(server):
    port, _ = server
    code, resp = raw(port, b"CONNECT api.target.com:443 HTTP/1.1\r\nHost: api.target.com:443\r\n\r\n")
    assert code == 501 and b"not a CONNECT proxy" in resp


def test_context_jar_is_owner_only(tmp_path):
    jar = tmp_path / "d" / "jar.json"
    ContextStore(jar).add(TrustedContext(domain="target.com", cookies={"sid": "SECRET"}))
    assert stat.S_IMODE(os.stat(jar).st_mode) == 0o600

def test_traffic_log_is_owner_only(tmp_path):
    p = tmp_path / "t.jsonl"
    append_private(str(p), "{}\n")
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600

def test_preexisting_dir_tightened(tmp_path):
    from sournois.security import ensure_private_dir
    d = tmp_path / "loose"; d.mkdir(mode=0o755); os.chmod(d, 0o755)
    ensure_private_dir(d)
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


@pytest.mark.parametrize("loc", ["https://api.target.com:8443/x",
                                 "http://api.target.com/x"])
def test_credentials_dropped_on_same_host_origin_change(loc):
    send = FakeHops([redirect(302, loc, cookies=["sid=s"]), OK])
    hdrs = [["Authorization", "Bearer SECRET"], ["Cookie", "session=SECRET"]]
    follow_redirects(send, guard(), "GET", "https://api.target.com/", hdrs, None, None)
    hop2 = send.calls[1]["hdrs"]
    assert "authorization" not in hop2 and "cookie" not in hop2, loc

def test_explicit_default_port_is_same_origin():
    send = FakeHops([redirect(302, "https://api.target.com:443/x"), OK])
    follow_redirects(send, guard(), "GET", "https://api.target.com/",
                     [["Authorization", "Bearer T"]], None, None)
    assert send.calls[1]["hdrs"]["authorization"] == "Bearer T"

@pytest.mark.parametrize("code", [307, 308])
def test_307_308_preserve_method_and_body(code):
    send = FakeHops([redirect(code, "/again"), OK])
    follow_redirects(send, guard(), "POST", "https://api.target.com/f",
                     [["Content-Type", "application/json"]], "e30=", "application/json")
    assert send.calls[1]["method"] == "POST" and send.calls[1]["body"] == "e30="

@pytest.mark.parametrize("code", [301, 302])
def test_301_302_keep_non_post_methods(code):
    send = FakeHops([redirect(code, "/again"), OK])
    follow_redirects(send, guard(), "PUT", "https://api.target.com/f", [], "e30=", "application/json")
    assert send.calls[1]["method"] == "PUT" and send.calls[1]["body"] == "e30="

@pytest.mark.parametrize("ip", ["64:ff9b::10.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::a9fe:a9fe",
                                "2002:7f00:1::1", "2002:0a00:0001::1",
                                "2001:0:4136:e378:8000:63bf:f5ff:fffe"])
def test_tunnelled_internal_ipv4_detected(ip):
    assert is_internal(ip), ip

def test_nat64_public_ipv4_still_allowed():
    assert not is_internal("64:ff9b::1.1.1.1")

def test_6to4_refused_entirely():
    assert is_internal("2002:0808:0808::1")

def test_dns_answer_with_nat64_internal_refused():
    g = guard(table={"api.target.com": ["64:ff9b::a9fe:a9fe"]})
    assert not g.check("api.target.com")

@pytest.mark.parametrize("raw", ["[fe80::1%eth0]", "[fe80::1%25eth0]:443", "fe80::1%eth0"])
def test_zone_id_host_rejected(raw):
    assert normalize_host(raw) == ""

def test_private_writers_refuse_symlink(tmp_path):
    from sournois.security import write_private
    target = tmp_path / "victim"; target.write_text("keep")
    link = tmp_path / "log.jsonl"; link.symlink_to(target)
    with pytest.raises(OSError):
        append_private(str(link), "x")
    assert target.read_text() == "keep"
    write_private(str(link), "new")
    assert target.read_text() == "keep" and not link.is_symlink()


import ipaddress as _ia

def _teredo(server: str, client: str) -> str:
    srv = int(_ia.IPv4Address(server))
    cli = (~int(_ia.IPv4Address(client))) & 0xFFFFFFFF
    return str(_ia.IPv6Address((0x20010000 << 96) | (srv << 64) | cli))

def test_teredo_client_decoded_with_bit_inversion():
    from sournois.security import _embedded_ipv4
    a = _ia.ip_address(_teredo("65.54.227.120", "10.0.0.1"))
    v4s = [str(x) for x in _embedded_ipv4(a)]
    assert "10.0.0.1" in v4s and "65.54.227.120" in v4s

@pytest.mark.parametrize("server,client", [("10.1.1.1", "8.8.8.8"),
                                           ("8.8.8.8", "192.168.1.1"),
                                           ("8.8.8.8", "1.1.1.1")])
def test_teredo_always_refused(server, client):
    assert is_internal(_teredo(server, client))

def test_6to4_embedded_v4_extracted():
    from sournois.security import _embedded_ipv4
    assert [str(x) for x in _embedded_ipv4(_ia.ip_address("2002:0a00:0001::1"))] == ["10.0.0.1"]

@pytest.mark.parametrize("ip", ["100::1", "2001:db8::1", "ff02::1", "fec0::1", "3fff::1", "5f00::1",
                                "198.18.0.1", "192.0.0.8", "240.0.0.1", "224.0.0.1", "192.88.99.1"])
def test_special_ranges_internal(ip):
    assert is_internal(ip)

def test_boundary_does_not_depend_on_is_global(monkeypatch):
    from sournois import security
    monkeypatch.setattr(_ia.IPv6Address, "is_global", property(lambda self: True))
    monkeypatch.setattr(_ia.IPv4Address, "is_global", property(lambda self: True))
    for ip in ("::1", "fe80::1", "fc00::1", "2001::1", "2002:0a00:1::1", "64:ff9b::a00:1",
               "127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1"):
        assert security.is_internal(ip), ip


def _post(port, head: bytes, body: bytes = b""):
    return raw(port, b"POST /x HTTP/1.1\r\nHost: api.target.com\r\n" + head + b"\r\n" + body)

def test_body_content_length_over_cap_413(server):
    port, b = server
    code, _ = _post(port, b"Content-Length: 99999999999\r\n")
    assert code == 413 and not b.seen

def test_body_chunk_over_cap_413(server):
    port, b = server
    code, _ = _post(port, b"Transfer-Encoding: chunked\r\n", b"7fffffff\r\nabc")
    assert code == 413 and not b.seen

@pytest.mark.parametrize("body", [b"zz\r\nab\r\n0\r\n\r\n",
                                  b"-1\r\nab\r\n0\r\n\r\n",
                                  b"1" * 9000 + b"\r\n",
                                  b"ffffffffffffffffff\r\n"])
def test_body_malformed_chunks_400(server, body):
    port, b = server
    code, _ = _post(port, b"Transfer-Encoding: chunked\r\n", body)
    assert code == 400 and not b.seen

def test_body_multiple_content_length_400(server):
    port, b = server
    code, _ = _post(port, b"Content-Length: 2\r\nContent-Length: 3\r\n", b"abc")
    assert code == 400 and not b.seen

def test_body_unsupported_te_501(server):
    port, b = server
    code, _ = _post(port, b"Transfer-Encoding: gzip, chunked\r\n", b"0\r\n\r\n")
    assert code == 501 and not b.seen

def test_body_invalid_content_length_400(server):
    port, b = server
    code, _ = _post(port, b"Content-Length: +5\r\n", b"abcde")
    assert code == 400 and not b.seen


def _jar_writer(path, i):
    ContextStore(path).add(TrustedContext(domain=f"h{i}.target.com", cookies={"c": str(i)}))

def test_jar_concurrent_writers_lose_nothing(tmp_path):
    import multiprocessing as mp
    jar = tmp_path / "jar.json"
    ctx = mp.get_context("spawn")
    ps = [ctx.Process(target=_jar_writer, args=(jar, i)) for i in range(12)]
    [p.start() for p in ps]
    [p.join() for p in ps]
    domains = {c.domain for c in ContextStore(jar).all()}
    assert domains == {f"h{i}.target.com" for i in range(12)}
    assert stat.S_IMODE(os.stat(f"{jar}.lock").st_mode) == 0o600


@pytest.mark.parametrize("raw_host,dialled", [
    ("API.Target.COM", "https://api.target.com/p?q=1"),
    ("api.target.com.", "https://api.target.com/p?q=1"),
    ("api.target.com:8443", "https://api.target.com:8443/p?q=1"),
])
def test_dialled_url_is_canonical(raw_host, dialled):
    send = FakeHops([OK])
    follow_redirects(send, guard(), "GET", f"https://{raw_host}/p?q=1", [], None, None)
    assert send.calls[0]["url"] == dialled


def test_legacy_ip_literal_dialled_in_canonical_form():
    g = ScopeGuard(Scope(allow=[PUBLIC]), None)
    send = FakeHops([OK])
    follow_redirects(send, g, "GET", f"https://{int(__import__('ipaddress').IPv4Address(PUBLIC))}/", [], None, None)
    assert send.calls[0]["url"] == f"https://{PUBLIC}/"


def test_invalid_port_refused_before_send():
    send = FakeHops([OK])
    out = follow_redirects(send, guard(), "GET", "https://api.target.com:99999/", [], None, None)
    assert not send.calls and out["refused"].status == 400


def test_redirect_to_invalid_port_not_followed():
    send = FakeHops([redirect(302, "https://api.target.com:70000/x"), OK])
    out = follow_redirects(send, guard(), "GET", "https://api.target.com/", [], None, None)
    assert len(send.calls) == 1 and "invalid-port" in out["redirectBlocked"]


def test_redirect_location_canonicalized():
    send = FakeHops([redirect(302, "https://WWW.Target.com./n"), OK])
    follow_redirects(send, guard(), "GET", "https://api.target.com/", [], None, None)
    assert send.calls[1]["url"] == "https://www.target.com/n"


def test_unrestricted_scope_allows_any_public_host():
    g = ScopeGuard(Scope(allow=[]), None, resolver=lambda h: [PUBLIC])
    v = g.check("whatever.example.com")
    assert v and v.ips == [PUBLIC]

def test_unrestricted_scope_still_blocks_internal_ip():
    g = ScopeGuard(Scope(allow=[]), None, resolver=lambda h: ["10.0.0.5"])
    v = g.check("internal.corp")
    assert not v and v.status == 451 and "internal" in v.reason

def test_unrestricted_scope_deny_still_wins():
    g = ScopeGuard(Scope(allow=[], deny=["secret.example.com"]), None, resolver=lambda h: [PUBLIC])
    assert not g.check("secret.example.com")
    assert g.check("public.example.com")
