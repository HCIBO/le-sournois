from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Callable

_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")
_LEGACY_V4_RE = re.compile(r"^[0-9a-fx.]+$")


def _legacy_ipv4(h: str):
    if not _LEGACY_V4_RE.match(h) or not any(c.isdigit() for c in h):
        return None
    try:
        return ipaddress.IPv4Address(socket.inet_aton(h))
    except (OSError, ValueError):
        return None


def parse_ip(h: str):
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = _legacy_ipv4(h)
    if ip is not None and ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip


def normalize_host(raw: str) -> str:
    h = (raw or "").strip().lower()
    if not h or "%" in h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        if end == -1:
            return ""
        rest = h[end + 1:]
        if rest and not re.fullmatch(r":\d{1,5}", rest):
            return ""
        h = h[1:end]
    elif h.count(":") == 1:
        h, port = h.split(":")
        if not port.isdigit():
            return ""
    h = h.rstrip(".")
    if not h:
        return ""
    ip = parse_ip(h)
    if ip is not None:
        return str(ip)
    if not _HOST_RE.match(h):
        return ""
    return h


_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
_TEREDO = ipaddress.ip_network("2001::/32")
_6TO4 = ipaddress.ip_network("2002::/16")

_V6_NEVER = tuple(ipaddress.ip_network(n) for n in (
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64",
    "2001::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28", "2001:db8::/32",
    "2002::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
))
_V4_NEVER = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
))


def _embedded_ipv4(ip):
    if ip.version != 6:
        return []
    out = []
    if ip.ipv4_mapped:
        out.append(ip.ipv4_mapped)
    if ip in _6TO4:
        out.append(ipaddress.IPv4Address((int(ip) >> 80) & 0xFFFFFFFF))
    if ip in _TEREDO:
        server, client = ip.teredo
        out += [server, client]
    if any(ip in n for n in _NAT64):
        out.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return out


def _v4_internal(v4) -> bool:
    return any(v4 in n for n in _V4_NEVER) or not v4.is_global


def is_internal(ip) -> bool:
    if isinstance(ip, str):
        ip = parse_ip(ip)
        if ip is None:
            return True
    if ip.version == 4:
        return _v4_internal(ip)
    if any(ip in n for n in _V6_NEVER) or not ip.is_global:
        return True
    return any(_v4_internal(v4) for v4 in _embedded_ipv4(ip))


def system_resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    out = []
    for fam, _, _, _, sa in infos:
        ip = str(parse_ip(sa[0].split("%")[0]))
        if ip not in out:
            out.append(ip)
    return out


@dataclass
class Verdict:
    ok: bool
    reason: str
    host: str = ""
    ips: list[str] = field(default_factory=list)
    status: int = 200

    def __bool__(self) -> bool:
        return self.ok


class ScopeGuard:
    def __init__(self, scope, rate=None, allow_internal: bool = False,
                 resolver: Callable[[str], list[str]] | None = None):
        self.scope = scope
        self.rate = rate
        self.allow_internal = allow_internal
        self.resolver = resolver or system_resolve

    def check(self, raw_host: str, count: bool = True) -> Verdict:
        host = normalize_host(raw_host)
        if not host:
            return Verdict(False, "invalid-host", raw_host or "", status=400)
        if not self.scope.allows(host):
            return Verdict(False, "out-of-scope", host, status=451)

        ip = parse_ip(host)
        if ip is not None:
            ips = [str(ip)]
        else:
            try:
                ips = self.resolver(host)
            except Exception as e:
                return Verdict(False, f"dns-failure: {e}", host, status=502)
            if not ips:
                return Verdict(False, "dns-empty", host, status=502)
        if not self.allow_internal:
            bad = [a for a in ips if is_internal(a)]
            if bad:
                return Verdict(False, f"resolves-to-internal-ip {','.join(bad)}", host, ips, status=451)

        if count and self.rate is not None and not self.rate.allow(host):
            return Verdict(False, "rate-limited", host, ips, status=429)
        return Verdict(True, "allowed", host, ips)


def append_private(path: str, text: str) -> None:
    import os
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def write_private(path: str, text: str) -> None:
    import os
    tmp = f"{path}.tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)


def ensure_private_dir(path) -> None:
    import os
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
