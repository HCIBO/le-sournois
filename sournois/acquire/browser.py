from __future__ import annotations

import time
from urllib.parse import urlparse

from ..context import TrustedContext
from .. import waf
from .base import Acquirer, AcquireError


class BrowserAcquirer(Acquirer):
    def __init__(self, headless: bool = False, timeout: float = 90.0, settle: float = 2.0):
        self.headless = headless
        self.timeout = timeout
        self.settle = settle

    def acquire(self, domain: str, url: str | None = None) -> TrustedContext:
        try:
            from playwright.sync_api import sync_playwright
        except Exception as e:
            raise AcquireError("playwright not installed — pip install playwright && playwright install chromium") from e

        target = url or f"https://{domain}/"
        if urlparse(target).hostname is None:
            raise AcquireError(f"bad url: {target}")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=self.headless)
            ctx = browser.new_context()
            page = ctx.new_page()
            ua = page.evaluate("() => navigator.userAgent")
            deadline = time.time() + self.timeout
            last_vendor = ""
            try:
                page.goto(target, wait_until="domcontentloaded", timeout=self.timeout * 1000)
            except Exception as e:
                browser.close()
                raise AcquireError(f"navigation failed: {e}") from e

            while time.time() < deadline:
                body = page.content()
                status_challenge = waf.is_challenge(200, {}, body) or _looks_like_interstitial(body)
                v = waf.fingerprint(200, {}, body)
                last_vendor = v[0] if v else last_vendor
                if not status_challenge:
                    break
                page.wait_for_timeout(1500)

            time.sleep(self.settle)
            raw = ctx.cookies()
            browser.close()

        cookies = {c["name"]: c["value"] for c in raw if _cookie_for_domain(c, domain)}
        if not cookies:
            raise AcquireError(f"no cookies harvested for {domain} — challenge may not have cleared")
        clearance = any(waf.relevant_cookie(n) for n in cookies)
        return TrustedContext(
            domain=domain, cookies=cookies, user_agent=ua,
            vendor=last_vendor, source="browser",
            ttl_seconds=1800.0 if clearance else 900.0,
        )


def _cookie_for_domain(c: dict, domain: str) -> bool:
    cd = (c.get("domain") or "").lstrip(".").lower()
    domain = domain.lstrip(".").lower()
    return cd == domain or domain.endswith("." + cd) or cd.endswith("." + domain) or cd == domain


def _looks_like_interstitial(body: str) -> bool:
    low = body.lower()
    return any(m in low for m in ("just a moment", "checking your browser", "verifying you are human",
                                  "please enable javascript and cookies"))
