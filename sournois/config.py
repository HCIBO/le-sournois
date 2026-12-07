from __future__ import annotations

import fnmatch
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

import yaml


class ConfigError(Exception):
    pass


@dataclass
class Scope:
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)

    def unrestricted(self) -> bool:
        return not self.allow or "*" in self.allow

    def allows(self, host: str) -> bool:
        from .security import normalize_host
        host = normalize_host(host)
        if not host:
            return False
        if any(fnmatch.fnmatch(host, p.lower()) for p in self.deny):
            return False
        if self.unrestricted():
            return True
        return any(fnmatch.fnmatch(host, p.lower()) for p in self.allow)


class RateLimiter:
    def __init__(self, per_host_rps: float = 5.0, global_rps: float = 20.0, window: float = 1.0):
        self.per_host = float(per_host_rps)
        self.global_ = float(global_rps)
        self.window = float(window)
        self.host_cap = max(1, int(round(self.per_host * self.window)))
        self.global_cap = max(1, int(round(self.global_ * self.window)))
        self._host_hits: dict[str, deque[float]] = {}
        self._global_hits: deque[float] = deque()
        self._lock = threading.Lock()

    def _prune(self, dq: deque[float], now: float) -> None:
        cutoff = now - self.window
        while dq and dq[0] < cutoff:
            dq.popleft()

    def allow(self, host: str) -> bool:
        now = time.monotonic()
        with self._lock:
            self._prune(self._global_hits, now)
            if len(self._global_hits) >= self.global_cap:
                return False
            dq = self._host_hits.setdefault(host, deque())
            self._prune(dq, now)
            if len(dq) >= self.host_cap:
                return False
            dq.append(now)
            self._global_hits.append(now)
            return True


@dataclass
class Config:
    authorized: bool = False
    engagement: str = ""
    scope: Scope = field(default_factory=Scope)
    rate: RateLimiter = field(default_factory=RateLimiter)
    context_store: str = ""
    allow_internal: bool = False

    def guard(self, resolver=None):
        from .security import ScopeGuard
        return ScopeGuard(self.scope, self.rate, allow_internal=self.allow_internal,
                          resolver=resolver)

    def require_authorized(self) -> None:
        if not self.authorized:
            raise ConfigError(
                "refusing to start: set `authorized: true` in the config only "
                "for an engagement you are authorized to test")
        if not self.engagement.strip():
            raise ConfigError("refusing to start: `engagement` (SOW / program ref) is required")


def load_config(path: str | Path) -> Config:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"config not found: {p}")
    data = yaml.safe_load(p.read_text()) or {}
    sc = data.get("scope", {}) or {}
    rl = data.get("rate", {}) or {}
    return Config(
        authorized=bool(data.get("authorized", False)),
        engagement=str(data.get("engagement", "")),
        scope=Scope(allow=list(sc.get("allow", []) or []), deny=list(sc.get("deny", []) or [])),
        rate=RateLimiter(
            per_host_rps=float(rl.get("per_host_rps", 5.0)),
            global_rps=float(rl.get("global_rps", 20.0)),
        ),
        context_store=str(data.get("context_store", "")),
        allow_internal=bool(data.get("allow_internal", False)),
    )
