from __future__ import annotations

import logging
import os
import sys
import time
from pathlib import Path

from mitmproxy import http

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from sournois.config import load_config
from sournois.context import ContextStore
from sournois import waf
from sournois.security import normalize_host

log = logging.getLogger("sournois")


class Sournois:
    def __init__(self) -> None:
        cfg_path = os.environ.get("SOURNOIS_CONFIG", "")
        if not cfg_path:
            raise SystemExit("set SOURNOIS_CONFIG=<config.yaml>")
        self.cfg = load_config(cfg_path)
        self.cfg.require_authorized()
        self.store = ContextStore(self.cfg.context_store or None)
        self.guard = self.cfg.guard()
        self.stale: set[str] = set()
        log.warning("Le Sournois armed for engagement %r — scope: %s",
                    self.cfg.engagement, ", ".join(self.cfg.scope.allow))

    def _merge_cookie(self, existing: str, inject: dict[str, str]) -> str:
        jar: dict[str, str] = {}
        for part in (existing or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                jar[k.strip()] = v.strip()
        jar.update(inject)
        return "; ".join(f"{k}={v}" for k, v in jar.items())

    @staticmethod
    def _refuse(flow: http.HTTPFlow, status: int, reason: str) -> None:
        flow.response = http.Response.make(
            status, f"Le Sournois refused: {reason}\n".encode(),
            {"Content-Type": "text/plain", "X-Sournois-Scope": f"BLOCKED:{reason}"[:160]})
        log.info("REFUSE %s (%s)", flow.request.host, reason)

    def http_connect(self, flow: http.HTTPFlow) -> None:
        v = self.guard.check(flow.request.host, count=False)
        if not v:
            self._refuse(flow, v.status, v.reason)

    def request(self, flow: http.HTTPFlow) -> None:
        host = flow.request.host
        hdr = flow.request.host_header
        if hdr and normalize_host(hdr) != normalize_host(host):
            self._refuse(flow, 400, "host-target-mismatch")
            return
        v = self.guard.check(host)
        if not v:
            self._refuse(flow, v.status, v.reason)
            return
        ctx = self.store.get_for_host(v.host)
        if not ctx:
            flow.request.headers["x-sournois"] = "no-context"
            return
        flow.request.headers["cookie"] = self._merge_cookie(
            flow.request.headers.get("cookie", ""), ctx.cookies)
        if ctx.user_agent:
            flow.request.headers["user-agent"] = ctx.user_agent
        for k, v in ctx.headers.items():
            flow.request.headers[k] = v
        flow.request.headers["x-sournois"] = f"ctx:{ctx.domain}:{ctx.source}"

    def response(self, flow: http.HTTPFlow) -> None:
        if not flow.response:
            return
        host = flow.request.host
        body = flow.response.get_text(strict=False) or ""
        if waf.is_challenge(flow.response.status_code, dict(flow.response.headers), body):
            if host not in self.stale:
                self.stale.add(host)
                v = waf.fingerprint(flow.response.status_code, dict(flow.response.headers), body)
                log.warning("STALE context for %s — %s challenged it (re-acquire needed)",
                            host, ",".join(v) or "waf")
            flow.response.headers["x-sournois"] = "challenged-stale"
        elif host in self.stale and flow.response.status_code < 400:
            self.stale.discard(host)


addons = [Sournois()]
