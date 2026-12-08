from __future__ import annotations

import time

from sournois.config import Scope, RateLimiter, Config, ConfigError, load_config
from sournois.context import TrustedContext, ContextStore
from sournois import waf


def test_scope_allow_deny():
    s = Scope(allow=["*.example.com", "www.example.net"], deny=["admin.example.com"])
    assert s.allows("www.example.com")
    assert s.allows("www.example.net")
    assert not s.allows("evil.com")
    assert not s.allows("admin.example.com")
    assert not s.allows("")

def test_scope_empty_means_unrestricted():
    s = Scope()
    assert s.unrestricted()
    assert s.allows("anything.com") and s.allows("api.whatever.io")
    assert not s.allows("")

def test_scope_star_is_unrestricted_but_deny_still_wins():
    s = Scope(allow=["*"], deny=["admin.example.com"])
    assert s.unrestricted()
    assert s.allows("www.example.com")
    assert not s.allows("admin.example.com")


def test_rate_per_host_cap():
    rl = RateLimiter(per_host_rps=3, global_rps=100)
    ok = [rl.allow("a.com") for _ in range(5)]
    assert ok[:3] == [True, True, True]
    assert ok[3] is False and ok[4] is False

def test_rate_global_cap_across_hosts():
    rl = RateLimiter(per_host_rps=100, global_rps=2)
    assert rl.allow("a.com") and rl.allow("b.com")
    assert rl.allow("c.com") is False

def test_rate_window_recovers():
    rl = RateLimiter(per_host_rps=2, global_rps=100, window=1.0)
    assert rl.allow("a.com") and rl.allow("a.com")
    assert rl.allow("a.com") is False
    time.sleep(1.05)
    assert rl.allow("a.com") is True


def test_require_authorized_gate():
    c = Config(authorized=False, engagement="x", scope=Scope(allow=["a.com"]))
    try:
        c.require_authorized(); assert False, "should refuse unauthorized"
    except ConfigError:
        pass
    c = Config(authorized=True, engagement="", scope=Scope(allow=["a.com"]))
    try:
        c.require_authorized(); assert False, "should refuse missing engagement"
    except ConfigError:
        pass
    Config(authorized=True, engagement="SOW-1", scope=Scope(allow=[])).require_authorized()
    Config(authorized=True, engagement="SOW-1", scope=Scope(allow=["a.com"])).require_authorized()

def test_load_config(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(
        "authorized: true\nengagement: SOW-42\n"
        "scope:\n  allow: ['*.example.com']\n  deny: ['x.example.com']\n"
        "rate:\n  per_host_rps: 7\n  global_rps: 30\n")
    c = load_config(p)
    assert c.authorized and c.engagement == "SOW-42"
    assert c.scope.allows("a.example.com") and not c.scope.allows("x.example.com")
    assert c.rate.per_host == 7 and c.rate.global_ == 30


def test_context_expiry_and_match():
    c = TrustedContext(domain="example.com", cookies={"reese84": "abc"}, ttl_seconds=100)
    assert c.matches("www.example.com") and c.matches("example.com")
    assert not c.matches("notexample.com") and not c.matches("example.com.evil.com")
    assert not c.expired(now=c.acquired_at + 50)
    assert c.expired(now=c.acquired_at + 100)

def test_context_cookie_header_and_roundtrip():
    c = TrustedContext(domain="x.com", cookies={"a": "1", "b": "2"}, user_agent="UA/1",
                       vendor="cloudflare", source="browser")
    assert c.cookie_header() == "a=1; b=2"
    assert TrustedContext.from_dict(c.to_dict()).to_dict() == c.to_dict()


def test_store_most_specific_wins():
    s = ContextStore()
    s.add(TrustedContext(domain="example.com", cookies={"x": "root"}))
    s.add(TrustedContext(domain="api.example.com", cookies={"x": "api"}))
    assert s.get_for_host("api.example.com").cookies["x"] == "api"
    assert s.get_for_host("www.example.com").cookies["x"] == "root"
    assert s.get_for_host("other.com") is None

def test_store_skips_expired_and_persists(tmp_path):
    jar = tmp_path / "jar.json"
    s = ContextStore(jar)
    s.add(TrustedContext(domain="x.com", cookies={"a": "1"}, ttl_seconds=100,
                         acquired_at=time.time() - 200))
    assert s.get_for_host("x.com") is None
    assert s.get_for_host("x.com", include_expired=True) is not None
    assert jar.exists()
    assert ContextStore(jar).get_for_host("x.com", include_expired=True) is not None


def test_fingerprint_imperva():
    v = waf.fingerprint(403, {"X-CDN": "Imperva", "X-Iinfo": "1-2-3"},
                        "Request unsuccessful. Incapsula incident ID: 1",
                        set_cookie_names=["visid_incap_123", "incap_ses_1_123"])
    assert v and v[0] == "imperva"

def test_fingerprint_cloudflare_and_challenge():
    hdr = {"Server": "cloudflare", "CF-RAY": "abc"}
    body = "Just a moment... /cdn-cgi/challenge-platform cf_chl_opt"
    assert "cloudflare" in waf.fingerprint(503, hdr, body)
    assert waf.is_challenge(503, hdr, body)
    assert not waf.is_challenge(200, {"Server": "cloudflare", "CF-RAY": "x"}, "<html>real content</html>")

def test_fingerprint_f5_akamai_datadome():
    assert "f5" in waf.fingerprint(403, {"Server": "BigIP"}, "The requested URL was rejected support ID")
    assert "akamai" in waf.fingerprint(403, {"Server": "AkamaiGHost"}, "Access Denied",
                                       set_cookie_names=["ak_bmsc"])
    assert "datadome" in waf.fingerprint(403, {"X-DataDome": "protected"}, "geo.captcha-delivery.com")

def test_clearance_cookie_names():
    assert "cf_clearance" in waf.clearance_cookies("cloudflare")
    assert waf.relevant_cookie("incap_ses_9_123")
    assert waf.relevant_cookie("cf_clearance")
    assert not waf.relevant_cookie("random_analytics_id")


def test_shipped_all_traffic_example_is_unrestricted_but_blocks_internal():
    from pathlib import Path
    from sournois.config import load_config
    cfg = load_config(str(Path(__file__).resolve().parent.parent / "scope.all-traffic.example.yaml"))
    cfg.require_authorized()
    assert cfg.scope.unrestricted()
    guard = cfg.guard()
    assert guard.check("93.184.216.34", count=False)
    assert not guard.check("127.0.0.1", count=False)
    assert not guard.check("169.254.169.254", count=False)


def test_bridge_domain_is_optional_for_mobile():
    from sournois.cli import build_parser
    args = build_parser().parse_args(["bridge", "-c", "scope.yaml", "--package", "com.example.app",
                                      "--upstream"])
    assert args.domain is None and args.upstream


def test_browser_bridge_requires_a_domain(capsys):
    from sournois.cli import build_parser, cmd_bridge
    args = build_parser().parse_args(["bridge", "-c", "scope.yaml", "--via", "browser"])
    assert cmd_bridge(args) == 2
    assert "--via browser needs" in capsys.readouterr().err


def test_upstream_without_domain_starts_and_arms_all_hosts(tmp_path, monkeypatch):
    import argparse
    from sournois import upstream as U
    seen = {}

    class FB:
        def __init__(self, **kw):
            seen.update(kw)

        def start(self):
            raise RuntimeError("stop-here")

        def stop(self):
            pass

    monkeypatch.setattr(U, "AppBridge", FB)
    monkeypatch.setattr(U, "DEFAULT_CONFDIR", tmp_path / "mitm")
    cfg = tmp_path / "scope.yaml"
    cfg.write_text('authorized: true\nengagement: "t"\nscope:\n  allow: ["*"]\n'
                   f'context_store: "{tmp_path}/s/jar.json"\n')
    a = argparse.Namespace(config=str(cfg), domain=None, package="x", device=None, mode="clean",
                           attach=False, no_follow=False, burp_host=None, bind="127.0.0.1", port=0)
    assert U.serve_upstream(a) == 2
    assert seen["domain"] == "*"


def _cfg(tmp_path, text):
    p = tmp_path / "scope.yaml"
    p.write_text(text)
    return str(p)


def test_config_reports_invalid_yaml_with_line(tmp_path):
    import pytest
    from sournois.config import ConfigError, load_config
    with pytest.raises(ConfigError, match=r"not valid YAML \(line \d+"):
        load_config(_cfg(tmp_path, "authorized: true\nscope: [\n"))


def test_config_rejects_non_mapping_and_bad_types(tmp_path):
    import pytest
    from sournois.config import ConfigError, load_config
    for text, msg in [("- a\n- b\n", "top level"),
                      ("authorized: true\nscope: [a]\n", "scope"),
                      ("authorized: true\nrate:\n  per_host_rps: fast\n", "must be a number"),
                      ("authorized: true\nrate:\n  global_rps: 0\n", "greater than 0"),
                      ("authorized: true\nscope:\n  allow:\n    - a: b\n", "list of host patterns")]:
        with pytest.raises(ConfigError, match=msg):
            load_config(_cfg(tmp_path, text))


def test_config_authorized_must_be_real_true(tmp_path):
    from sournois.config import load_config
    assert not load_config(_cfg(tmp_path, 'authorized: "false"\n')).authorized
    assert not load_config(_cfg(tmp_path, 'authorized: "true"\n')).authorized
    assert load_config(_cfg(tmp_path, "authorized: true\n")).authorized


def test_config_single_string_allow_is_accepted(tmp_path):
    from sournois.config import load_config
    cfg = load_config(_cfg(tmp_path, 'authorized: true\nscope:\n  allow: "*.example.com"\n'))
    assert cfg.scope.allow == ["*.example.com"]


def test_config_missing_file_explains_next_step(tmp_path):
    import pytest
    from sournois.config import ConfigError, load_config
    with pytest.raises(ConfigError, match="scope.example.yaml"):
        load_config(str(tmp_path / "scope.yaml"))


def test_acquire_requires_authorization(tmp_path, capsys):
    from sournois.cli import main
    assert main(["acquire", "browser", "example.com", "-c", _cfg(tmp_path, 'engagement: "x"\n')]) == 2
    assert "authorized: true" in capsys.readouterr().err


def test_proxy_uses_mitmdump_from_the_venv(tmp_path, monkeypatch):
    import subprocess
    import sys
    from pathlib import Path
    from sournois import cli
    seen = {}
    monkeypatch.setattr(subprocess, "call", lambda cmd, env=None: seen.setdefault("cmd", cmd) and 0)
    monkeypatch.setenv("PATH", "/nonexistent")
    cfg = _cfg(tmp_path, 'authorized: true\nengagement: "x"\n')
    cli.main(["proxy", "-c", cfg])
    expected = Path(sys.executable).parent / "mitmdump"
    if expected.exists():
        assert seen["cmd"][0] == str(expected)


def test_friendly_error_for_missing_chromium():
    from sournois.acquire.base import friendly_error
    msg = friendly_error(Exception("Executable doesn't exist at /x/chrome"))
    assert "install chromium" in msg


def test_device_kind_labels_local_emulators():
    from sournois.device import _android_kind
    assert _android_kind("127.0.0.1:6555") == "android-emulator"
    assert _android_kind("emulator-5554") == "android-emulator"
    assert _android_kind("R58M12345") == "android-physical"


def test_agent_cache_key_changes_with_content(tmp_path, monkeypatch):
    import pytest
    pytest.importorskip("frida")
    from sournois.acquire import mobile as M
    src = tmp_path / "harvest.js"
    src.write_text("a")
    k1 = M._agent_key(src)
    src.write_text("b")
    assert M._agent_key(src) != k1
