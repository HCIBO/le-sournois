import importlib
import sys

import pytest

mitm = pytest.importorskip("mitmproxy")
from mitmproxy.test import tflow, tutils

GOOD_IP = "93.184.216.34"


@pytest.fixture
def addon(tmp_path, monkeypatch):
    cfg = tmp_path / "scope.yaml"
    cfg.write_text("authorized: true\nengagement: test\nscope:\n  allow: ['in.scope.com']\n")
    monkeypatch.setenv("SOURNOIS_CONFIG", str(cfg))
    sys.modules.pop("sournois.proxy", None)
    mod = importlib.import_module("sournois.proxy")
    a = mod.addons[0]
    a.guard = a.cfg.guard(resolver=lambda h: [GOOD_IP])
    return a


def _flow(host, host_header):
    req = tutils.treq(host=host, port=443, scheme=b"https", authority=b"",
                      headers=((b"host", host_header.encode()),))
    f = tflow.tflow(req=req)
    f.response = None
    return f


def test_host_header_cannot_smuggle_out_of_scope_target(addon):
    f = _flow("evil.example.net", "in.scope.com")
    addon.request(f)
    assert f.response is not None and f.response.status_code == 400
    assert b"host-target-mismatch" in f.response.content


def test_out_of_scope_target_refused_even_with_matching_header(addon):
    f = _flow("evil.example.net", "evil.example.net")
    addon.request(f)
    assert f.response is not None and f.response.status_code == 451


def test_in_scope_passes(addon):
    f = _flow("in.scope.com", "in.scope.com:443")
    addon.request(f)
    assert f.response is None
    assert f.request.headers.get("x-sournois") == "no-context"


def test_connect_out_of_scope_refused(addon):
    f = _flow("evil.example.net", "evil.example.net")
    f.request.method = "CONNECT"
    addon.http_connect(f)
    assert f.response is not None and f.response.status_code == 451


def test_connect_in_scope_allowed(addon):
    f = _flow("in.scope.com", "in.scope.com")
    f.request.method = "CONNECT"
    addon.http_connect(f)
    assert f.response is None
