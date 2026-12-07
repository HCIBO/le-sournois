from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path


def _host_matches_domain(host: str, domain: str) -> bool:
    host, domain = host.lower().lstrip("."), domain.lower().lstrip(".")
    return host == domain or host.endswith("." + domain)


@dataclass
class TrustedContext:
    domain: str
    cookies: dict[str, str] = field(default_factory=dict)
    user_agent: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    vendor: str = ""
    source: str = ""
    acquired_at: float = field(default_factory=time.time)
    ttl_seconds: float = 1800.0

    def age(self, now: float | None = None) -> float:
        return (now if now is not None else time.time()) - self.acquired_at

    def expired(self, now: float | None = None) -> bool:
        return self.ttl_seconds > 0 and self.age(now) >= self.ttl_seconds

    def matches(self, host: str) -> bool:
        return _host_matches_domain(host, self.domain)

    def cookie_header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def to_dict(self) -> dict:
        return {
            "domain": self.domain, "cookies": self.cookies, "user_agent": self.user_agent,
            "headers": self.headers, "vendor": self.vendor, "source": self.source,
            "acquired_at": self.acquired_at, "ttl_seconds": self.ttl_seconds,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "TrustedContext":
        return cls(
            domain=d["domain"], cookies=dict(d.get("cookies", {})),
            user_agent=d.get("user_agent", ""), headers=dict(d.get("headers", {})),
            vendor=d.get("vendor", ""), source=d.get("source", ""),
            acquired_at=float(d.get("acquired_at", time.time())),
            ttl_seconds=float(d.get("ttl_seconds", 1800.0)),
        )


class ContextStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._by_domain: dict[str, TrustedContext] = {}
        if self.path and self.path.exists():
            self.load()

    def _locked(self):
        import fcntl
        from contextlib import contextmanager
        from .security import ensure_private_dir

        @contextmanager
        def cm():
            ensure_private_dir(self.path.parent)
            fd = os.open(f"{self.path}.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
        return cm()

    def add(self, ctx: TrustedContext) -> None:
        key = ctx.domain.lower().lstrip(".")
        if not self.path:
            self._by_domain[key] = ctx
            return
        with self._locked():
            if self.path.exists():
                self.load()
            self._by_domain[key] = ctx
            self._write()

    def get_for_host(self, host: str, now: float | None = None, include_expired: bool = False) -> TrustedContext | None:
        cands = [c for c in self._by_domain.values() if c.matches(host)]
        if not include_expired:
            cands = [c for c in cands if not c.expired(now)]
        if not cands:
            return None
        return max(cands, key=lambda c: len(c.domain))

    def purge_expired(self, now: float | None = None) -> int:
        if not self.path:
            stale = [d for d, c in self._by_domain.items() if c.expired(now)]
            for d in stale:
                del self._by_domain[d]
            return len(stale)
        with self._locked():
            if self.path.exists():
                self.load()
            stale = [d for d, c in self._by_domain.items() if c.expired(now)]
            for d in stale:
                del self._by_domain[d]
            if stale:
                self._write()
        return len(stale)

    def all(self) -> list[TrustedContext]:
        return list(self._by_domain.values())

    def save(self) -> None:
        if not self.path:
            return
        with self._locked():
            self._write()

    def _write(self) -> None:
        from .security import write_private, ensure_private_dir
        ensure_private_dir(self.path.parent)
        write_private(str(self.path), json.dumps([c.to_dict() for c in self._by_domain.values()], indent=2))

    def load(self) -> None:
        data = json.loads(Path(self.path).read_text() or "[]")
        self._by_domain = {}
        for d in data:
            c = TrustedContext.from_dict(d)
            self._by_domain[c.domain.lower().lstrip(".")] = c
