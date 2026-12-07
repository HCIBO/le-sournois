from __future__ import annotations

import re

VENDORS: dict[str, dict] = {
    "cloudflare": {
        "clearance_cookies": ["cf_clearance"],
        "session_cookies": ["__cf_bm", "__cfruid"],
        "header_markers": {"server": "cloudflare", "cf-ray": ""},
        "body_markers": [
            "Just a moment", "cf-browser-verification", "challenge-platform",
            "cf_chl_opt", "/cdn-cgi/challenge-platform",
        ],
        "challenge_status": [403, 503, 429],
    },
    "imperva": {
        "clearance_cookies": ["reese84"],
        "session_cookies": ["incap_ses_", "visid_incap_", "nlbi_"],
        "header_markers": {"x-cdn": "Imperva", "x-iinfo": ""},
        "body_markers": ["_Incapsula_Resource", "Incapsula incident", "SWJIYLWA"],
        "challenge_status": [403],
    },
    "f5": {
        "clearance_cookies": [],
        "session_cookies": ["TS", "BIGipServer", "f5avraaaaaaaaaaaaaaaa"],
        "header_markers": {"server": "BigIP"},
        "body_markers": ["The requested URL was rejected", "Please consult with your administrator",
                         "support ID"],
        "challenge_status": [403],
    },
    "akamai": {
        "clearance_cookies": ["_abck"],
        "session_cookies": ["ak_bmsc", "bm_sz", "bm_sv"],
        "header_markers": {"server": "AkamaiGHost", "x-akamai-transformed": ""},
        "body_markers": ["Access Denied", "Reference&#32;&#35;", "errors.edgesuite.net"],
        "challenge_status": [403],
    },
    "datadome": {
        "clearance_cookies": ["datadome"],
        "session_cookies": [],
        "header_markers": {"x-datadome": "", "x-dd-b": ""},
        "body_markers": ["geo.captcha-delivery.com", "DataDome"],
        "challenge_status": [403, 405],
    },
}


def _cookie_matches(name: str, patterns: list[str]) -> bool:
    return any(name == p or name.startswith(p) for p in patterns)


def fingerprint(status: int, headers: dict[str, str], body: str | bytes = "",
                set_cookie_names: list[str] | None = None) -> list[str]:
    h = {k.lower(): (v or "") for k, v in (headers or {}).items()}
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    names = set_cookie_names or []
    hits: list[tuple[str, int]] = []
    for vendor, spec in VENDORS.items():
        score = 0
        for mk, mv in spec["header_markers"].items():
            if mk in h and (mv == "" or mv.lower() in h[mk].lower()):
                score += 2
        for n in names:
            if _cookie_matches(n, spec["clearance_cookies"]) or _cookie_matches(n, spec["session_cookies"]):
                score += 2
        if body:
            for m in spec["body_markers"]:
                if m in body:
                    score += 1
                    break
        if score:
            hits.append((vendor, score))
    hits.sort(key=lambda x: -x[1])
    return [v for v, _ in hits]


def is_challenge(status: int, headers: dict[str, str], body: str | bytes = "") -> bool:
    vendors = fingerprint(status, headers, body)
    if not vendors:
        return False
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    for v in vendors:
        spec = VENDORS[v]
        if status in spec["challenge_status"] and any(m in body for m in spec["body_markers"]):
            return True
    return False


def clearance_cookies(vendor: str) -> list[str]:
    spec = VENDORS.get(vendor, {})
    return list(spec.get("clearance_cookies", [])) + list(spec.get("session_cookies", []))


def relevant_cookie(name: str, vendors: list[str] | None = None) -> bool:
    for v in (vendors or VENDORS.keys()):
        spec = VENDORS[v]
        if _cookie_matches(name, spec["clearance_cookies"]) or _cookie_matches(name, spec["session_cookies"]):
            return True
    return False
