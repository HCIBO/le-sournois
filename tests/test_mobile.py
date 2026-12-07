from __future__ import annotations

import pytest

from sournois.acquire.mobile import context_from_capture, build_agent, AGENT_DIR


def test_capture_to_context_android_style():
    cap = {"url": "https://api.x.com/v1/me", "headers": {
        "User-Agent": "okhttp/4.12.0", "Cookie": "incap_ses_1_2=abc; visid_incap_2=def",
        "Authorization": "Bearer t", "X-App-Version": "7.3", "Host": "api.x.com",
        "Content-Length": "0"}}
    c = context_from_capture("x.com", "com.x.app", cap)
    assert c.user_agent == "okhttp/4.12.0"
    assert c.cookies == {"incap_ses_1_2": "abc", "visid_incap_2": "def"}
    assert c.headers == {"Authorization": "Bearer t", "X-App-Version": "7.3"}
    assert c.source == "mobile:com.x.app" and c.domain == "x.com"


def test_capture_to_context_lowercase_ios_style():
    cap = {"headers": {"user-agent": "App/1 CFNetwork", "cookie": "a=1"}}
    c = context_from_capture("x.com", "com.x.ios", cap)
    assert c.user_agent == "App/1 CFNetwork" and c.cookies == {"a": "1"} and c.headers == {}


@pytest.mark.skipif(not (AGENT_DIR / "node_modules" / "frida-java-bridge").exists(),
                    reason="agent deps not installed")
def test_agent_bundle_builds():
    b = build_agent(force=True)
    assert "arm" in b and len(b) > 10000
