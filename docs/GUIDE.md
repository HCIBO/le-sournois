# Le Sournois — Usage Guide

A complete, step-by-step walkthrough: from a fresh machine to sending your first
request through a target app and interpreting the result. For a quick overview,
see the [README](../README.md).

> Use Le Sournois only against systems you are authorized to test.

---

## 1. Concept

Le Sournois does not defeat a WAF's detection. It sends your request through a
client the target already accepts — the app's own `OkHttpClient`, driven through
Frida — so the request carries the app's real TLS stack and headers. You craft
and modify requests in Burp/curl as usual; Le Sournois is the transport that
carries them the last mile.

```
Burp / ZAP / curl ──► Le Sournois ──(Frida RPC)──► app's own OkHttp ──► target
                         │
                         └─ scope guard · DNS pinning · rate cap · audit log
```

---

## 2. Prerequisites

| Requirement | Notes |
|---|---|
| Python 3.10+ | The harness and CLI. |
| Node.js 18+ | Builds the Frida agent bundle. |
| A rooted Android device or emulator | Genymotion or a physical rooted device. |
| `frida-server` on the device | Version must match your host Frida version. |
| `adb` | Device discovery and shell. |
| Burp Suite (or ZAP / curl) | Your interception tool. |

Check your host Frida version with `frida --version`, then put the matching
`frida-server` binary on the device.

---

## 3. Install

System packages on Debian / Kali / Ubuntu:

```bash
sudo apt install python3 python3-venv python3-pip nodejs npm adb
```

On macOS (with [Homebrew](https://brew.sh)):

```bash
brew install python node
brew install --cask android-platform-tools
```

macOS ships an older system `python3`; if `install.sh` reports Python < 3.10, run
it with Homebrew's: `PYTHON=$(brew --prefix)/bin/python3 ./install.sh`.

Clone and install:

```bash
git clone https://github.com/HCIBO/le-sournois.git
cd le-sournois
./install.sh
```

`install.sh` creates a virtualenv in `.venv`, upgrades pip, installs Le Sournois
with its dependencies (including `pytest`) and builds the Frida agent. If a
prerequisite is missing it stops and tells you which package to install.

Activate the environment and verify:

```bash
source .venv/bin/activate
le-sournois --version
le-sournois devices
```

`devices` should list your device, e.g. `[android-emulator] 127.0.0.1:5555 (Phone)`.

**Every new terminal:** `cd` into the `le-sournois` folder and run
`source .venv/bin/activate` before using `le-sournois`. Without activating, use
`./sournois.sh <command>` instead (for example `./sournois.sh devices`).

Browser transport only: `playwright install chromium`.

Manual install, one line at a time (if you prefer not to use the script):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
cd agent
npm install
cd ..
```

---

## 4. Start frida-server on the device

The server must be running before the bridge attaches. On an emulator:

```bash
adb shell
su 0
setsid /data/local/tmp/frida-server &
exit
exit
```

Confirm from the host:

```bash
frida-ps -U | head
```

A process list means Frida is connected. If you get a version-mismatch error,
align the device `frida-server` with your host `frida --version`.

---

## 5. Write an engagement config

Two starting points ship with the repo. Copy one to `scope.yaml` and set
`engagement` to name your authorization.

**Only the hosts you list** (`scope.example.yaml`):

```bash
cp scope.example.yaml scope.yaml
```

```yaml
authorized: true
engagement: "ACME mobile pentest - SOW-2026-001"
scope:
  allow: ["*.example.com", "*.example.net"]
  deny: ["admin.example.com"]
rate:
  per_host_rps: 5
  global_rps: 20
context_store: ".sournois/jar.json"
```

**All of the app's traffic, scope decided later** (`scope.all-traffic.example.yaml`):

```bash
cp scope.all-traffic.example.yaml scope.yaml
```

```yaml
authorized: true
engagement: "ACME mobile pentest - SOW-2026-001"
scope:
  allow: ["*"]
  deny: []
rate:
  per_host_rps: 5
  global_rps: 20
context_store: ".sournois/jar.json"
```

Every public host the app talks to goes through. Internal addresses (loopback,
private ranges, cloud metadata) are still refused unless you set
`allow_internal: true`, and the rate cap still applies. The generated Burp
import file then holds a single `*` rule; when you know your scope, replace `*`
with the in-scope patterns (and add any `deny` entries) and restart the bridge.

- `authorized` **must** be `true`, and `engagement` must name the authorization.
- `scope.allow` is your choice: list the in-scope hosts, or leave it empty (or
  `["*"]`) to let all of the app's traffic through.
- `scope.deny` is always honored, even when `allow` is empty.
- Set `allow_internal: true` only for an internal-network engagement.

The config and everything under `context_store` can reference real hosts, so keep
`scope.yaml` and `scope-*.yaml` out of any public repo (the shipped `.gitignore`
already excludes them).

---

## 6. Start the bridge as an upstream proxy (recommended)

```bash
le-sournois bridge api.example.com -c scope.yaml \
    --via mobile --package com.example.app --mode clean --upstream
```

- The app is spawned fresh. To use an app that is already running (for example,
  one you launched past its root/pinning checks), add `--attach`.
- Wait for `app OkHttpClient captured — transport ready`. If instead you see a
  warning that no client was captured, trigger one request inside the app (open a
  screen that calls the API) and it will be captured.
- A Burp import file is written to `.sournois/burp-upstream.json`.

**Modes:**

- `--mode clean` — a fresh OkHttp client. Raw responses; you control every header.
- `--mode app` — the app's own client, including its cookie jar and interceptors.
  Useful when the app signs or authenticates requests. Note: some apps'
  interceptors convert API error responses into exceptions; if a request returns
  `502` with an interceptor exception in `X-Sournois-ErrorDetail`, use `--mode clean`.

---

## 7. Point Burp at the bridge

**Settings → Network → Connections → Upstream proxy servers → Add:**

![Burp upstream proxy rule](img/SS1.png)

| Destination host | Proxy host | Proxy port |
|---|---|---|
| `*.example.com` (one rule per scope pattern, or `*` for all) | `127.0.0.1` | `8899` |

Or import `.sournois/burp-upstream.json` from **Settings → User settings → Import**;
it contains one rule per scope pattern, so traffic for other hosts keeps going
direct (your Firebase/analytics/CDN background traffic is not routed through the
bridge).

Now use Burp normally. Every in-scope request you send — from Proxy, Repeater or
Intruder — is executed by the app and returns the real response.

---

## 8. Alternatives to the upstream proxy

**Direct bridge** (single Repeater tab or curl):

```bash
le-sournois bridge api.example.com -c scope.yaml --via mobile --package com.example.app
curl -i http://127.0.0.1:8899/v1/status -H 'Host: api.example.com'
```

In Burp Repeater: target `127.0.0.1`, port `8899`, HTTPS off, keep the real `Host`
header.

**Browser transport** (web challenges):

```bash
le-sournois bridge www.example.com -c scope.yaml --via browser --headful
```

Chromium solves the challenge once, then requests run inside that page. Treat it
as a short live session, not a long-running proxy. `--upstream` is mobile-only.

**Cookie-inject proxy** (lightweight, cookie-based WAFs only):

```bash
le-sournois acquire browser app.example.com -c scope.yaml
le-sournois contexts -c scope.yaml
le-sournois proxy -c scope.yaml --port 8888      # Burp upstream → 127.0.0.1:8888
```

---

## 9. Reading the response headers

Every response Le Sournois returns carries diagnostics:

| Header | Meaning |
|---|---|
| `X-Sournois-Transport` | Which client executed the request (e.g. `MOBILE/OkHttp`). |
| `X-Sournois-Http` | Negotiated HTTP version (`h2`, `http/1.1`). |
| `X-Sournois-Tls` | The TLS stack used (`app-network-stack`). |
| `X-Sournois-Scope` | `ALLOWED`, or `BLOCKED:<reason>`. |
| `X-Sournois-Pinned` | Host → approved IP(s) the request was pinned to. |
| `X-Sournois-Hops` | Redirect status codes followed, if any. |
| `X-Sournois-Duration` | Round-trip time. |
| `X-Sournois-ErrorDetail` | Present on a `502`: the underlying error. |

A traffic log (JSONL, owner-only) is written next to `context_store`.

---

## 10. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `refusing to start: set authorized: true` | `authorized` is not `true` in the config. |
| `le-sournois: command not found` | The virtualenv is not active in this terminal. `cd le-sournois && source .venv/bin/activate`, or use `./sournois.sh <command>`. |
| `error: externally-managed-environment` on `pip install` | pip ran outside the virtualenv (usually because `python3 -m venv` failed). Install `python3-venv` (macOS: `brew install python`), then run `./install.sh`. |
| `ensurepip is not available` / venv creation fails | `sudo apt install python3-venv` (macOS: `brew install python`), then `./install.sh`. |
| `refusing: cannot listen on 127.0.0.1:8899` | Another instance (often a previous bridge) holds the port. Stop it, or pass `--port <n>` and use that port in Burp. |
| `refusing: <host> -> out-of-scope` | Host not matched by `scope.allow` (or hit `scope.deny`). |
| `refusing: <host> -> resolves-to-internal-ip` | Host resolves to a private/loopback/metadata address. Use `allow_internal: true` only for internal engagements. |
| `no app client captured yet` | The app hasn't made an OkHttp request yet. Open a screen that calls the API, then retry. |
| `502` + interceptor exception in `X-Sournois-ErrorDetail` | An app interceptor turned the response into an exception. Use `--mode clean`. |
| Flood of `451` for Firebase/Google/analytics hosts | Your Burp upstream rule routes `*` (everything). Scope the rule to your target patterns so unrelated traffic goes direct. |
| App shows no traffic / is stuck | Root detection or certificate pinning. Launch the app so it runs normally first, then attach with `--attach`. |
| Frida `spawn`/`attach` fails on an emulator | Start `frida-server` detached (`setsid`) from a native root shell; match host and device Frida versions. |

---

## 11. Device integration tests

Run against an app and host you are authorized to test (`install.sh` already
installed `pytest`):

```bash
LESOURNOIS_DEVICE=<adb-serial> \
LESOURNOIS_PACKAGE=com.example.app \
LESOURNOIS_HOST=api.example.com \
LESOURNOIS_PATH=/v1/status \
python -m pytest -q
```

Optional: `LESOURNOIS_EXPECT` (expected status code, default `200`),
`LESOURNOIS_UNPINNED_HOST` (a host used for the fail-closed check).
