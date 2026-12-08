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
        raise ConfigError(f"config not found: {p} (copy scope.example.yaml or "
                          f"scope.all-traffic.example.yaml to {p.name} first)")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
        raise ConfigError(f"{p} is not valid YAML{where}: {getattr(e, 'problem', None) or e}") from None
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"cannot read {p}: {e}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{p}: expected keys such as `authorized:` and `scope:` at the top level")
    sc = data.get("scope") or {}
    rl = data.get("rate") or {}
    if not isinstance(sc, dict):
        raise ConfigError(f"{p}: `scope` must contain `allow:` and/or `deny:` lists")
    if not isinstance(rl, dict):
        raise ConfigError(f"{p}: `rate` must contain `per_host_rps:` and/or `global_rps:`")

    def patterns(key):
        v = sc.get(key) or []
        if isinstance(v, str):
            v = [v]
        if not isinstance(v, list) or not all(isinstance(x, (str, int, float)) for x in v):
            raise ConfigError(f"{p}: `scope.{key}` must be a list of host patterns, e.g. [\"*.example.com\"]")
        return [str(x).strip() for x in v if str(x).strip()]

    def number(key, default):
        v = rl.get(key, default)
        try:
            f = float(v)
        except (TypeError, ValueError):
            raise ConfigError(f"{p}: `rate.{key}` must be a number (got {v!r})") from None
        if f <= 0:
            raise ConfigError(f"{p}: `rate.{key}` must be greater than 0")
        return f

    return Config(
        authorized=data.get("authorized") is True,
        engagement=str(data.get("engagement") or ""),
        scope=Scope(allow=patterns("allow"), deny=patterns("deny")),
        rate=RateLimiter(per_host_rps=number("per_host_rps", 5.0), global_rps=number("global_rps", 20.0)),
        context_store=str(data.get("context_store") or ""),
        allow_internal=data.get("allow_internal") is True,
    )
