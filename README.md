<p align="center">
  <img src="docs/img/logo.svg" alt="Le Sournois" width="720">
</p>

Trusted-client-context harness for **authorized** mobile and web penetration testing. Version 0.4.0.

On many engagements the target app talks to its API without trouble, while the
same request sent from Burp or curl is rejected by the WAF or bot-manager in
front of it. Le Sournois lets an authorized tester send their requests through
the client the target already accepts: the app's own HTTP stack on a test
device, or a browser session that has completed the site's challenge.

![CLI](docs/img/cli-help.svg)

> **New here?** Read the step-by-step [Usage Guide](docs/GUIDE.md) (A–Z: device setup → first request → troubleshooting).

## How it works

```
Burp / ZAP / curl ──► Le Sournois ──(Frida RPC)──► app's own OkHttp ──► target
                         │
                         └─ scope guard · DNS pinning · rate cap · audit log
```

Requests are executed by the target app's own `OkHttpClient` (driven through
Frida), so they carry the app's real TLS stack and headers. Every request first
passes the scope guard; nothing leaves the harness unless it is in scope.

| Mode | Command | Use it for |
|---|---|---|
| **Upstream proxy** (recommended) | `bridge … --upstream` | Set once as Burp's upstream proxy; Proxy, Repeater and Intruder then work as usual |
| Direct bridge | `bridge …` | Point a single Repeater tab or curl at `127.0.0.1:8899` with the real `Host` header |
| Browser transport | `bridge … --via browser` | Web targets: requests run inside a live Chromium session (best for short sessions) |
| Cookie-inject proxy | `acquire` + `proxy` | Lightweight: replays a captured session's cookies and User-Agent |

## Install

Requirements: Python 3.10+, Node.js 18+, `adb`, and a rooted Android device or
emulator running `frida-server` (matching your host Frida version).

Install the system packages first. On Debian / Kali / Ubuntu:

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

Then:

```bash
git clone https://github.com/HCIBO/le-sournois.git
cd le-sournois
./install.sh
source .venv/bin/activate
le-sournois devices
```

`install.sh` creates `.venv`, upgrades pip, installs Le Sournois with its
dependencies and builds the Frida agent. It stops with a clear message if a
prerequisite is missing.

> **Open a new terminal?** Run `source .venv/bin/activate` again from the
> `le-sournois` folder, otherwise you get `le-sournois: command not found`.
> Without activating, `./sournois.sh <command>` works too.

For the browser transport only: `playwright install chromium`.

<details>
<summary>Manual install (without install.sh)</summary>

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
cd agent
npm install
cd ..
le-sournois devices
```

Run each line separately; if `python3 -m venv` fails, install `python3-venv` first.
</details>

## Quick start (upstream proxy)

1. Write an engagement config (see [Configuration](#configuration)). Pick one:

   ```bash
   cp scope.example.yaml scope.yaml               # only the hosts you list
   cp scope.all-traffic.example.yaml scope.yaml   # all of the app's traffic; narrow it later
   ```

   Edit `engagement` in the copy to name your authorization.

2. Start the bridge as an upstream proxy (the app is spawned; add `--attach` to
   use an app that is already running):

   ```bash
   le-sournois bridge api.example.com -c scope.yaml \
       --via mobile --package com.example.app --mode clean --upstream
   ```

   Wait for `app OkHttpClient captured — transport ready`.

3. In Burp: **Settings → Network → Connections → Upstream proxy servers → Add**

   | Destination host | Proxy host | Proxy port |
   |---|---|---|
   | `*.example.com` (one rule per scope pattern, or `*`) | `127.0.0.1` | `8899` |

   ![Burp upstream proxy rule](docs/img/SS1.png)

   Or import the generated `.sournois/burp-upstream.json` (**Settings → User
   settings → Import**). It contains one rule per scope pattern, so traffic for
   other hosts keeps going direct.

4. Use Burp normally. Every in-scope request you send is executed by the app.

`--mode clean` uses a fresh OkHttp client (raw responses, you control headers).
`--mode app` reuses the app's own client: its cookie jar and interceptors. Some
apps' interceptors turn API error responses into exceptions; if you see a 502
with an interceptor exception in `X-Sournois-ErrorDetail`, switch to `--mode clean`.

## Direct bridge

```bash
le-sournois bridge api.example.com -c scope.yaml --via mobile --package com.example.app
curl -i http://127.0.0.1:8899/v1/status -H 'Host: api.example.com'
```

Burp Repeater: target `127.0.0.1`, port `8899`, HTTPS off, keep the real `Host` header.

## Browser transport

```bash
le-sournois bridge www.example.com -c scope.yaml --via browser --headful
```

A Chromium window completes the site's challenge once, then requests run inside
that page. Some challenge types re-check repeated automated requests; treat this
mode as a short live session rather than a long-running proxy. `--upstream` is
mobile-only.

## Cookie-inject proxy

```bash
le-sournois acquire browser app.example.com -c scope.yaml
le-sournois contexts -c scope.yaml
le-sournois proxy -c scope.yaml --port 8888
```

Burp upstream proxy → `127.0.0.1:8888`. This mode uses Python's TLS stack, so it
only helps where the WAF decision is cookie-based.

## Configuration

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

| Key | Meaning |
|---|---|
| `authorized` | Must be `true`. Set it only for a target you have written authorization to test. |
| `engagement` | Required. Program or SOW reference, recorded with the session. |
| `scope.allow` | Shell-glob host patterns. Leave empty (or `["*"]`) to allow all of the app's traffic. |
| `scope.deny` | Patterns that are always refused, even when `allow` is empty. |
| `rate` | Per-host and global requests per second. |
| `context_store` | Where acquired contexts, the traffic log and the Burp import file are written (owner-only permissions). |
| `allow_internal` | Optional, default `false`. Set `true` only for internal-network engagements. |

## Guardrails

Every transport goes through one scope guard:

- **Authorization gate**: no start without `authorized: true` and an engagement reference.
- **Host normalization** before any decision: case, port, trailing dot, IPv6
  brackets, IPv4-mapped IPv6 and legacy IPv4 forms (`0x7f.1`, `2130706433`) are
  canonicalized; malformed hosts are rejected.
- **Allowlist / denylist**: out of scope → `451`.
- **Internal address block**: a host resolving to loopback, private, link-local,
  CGNAT, metadata or tunnelled ranges is refused (`451`).
- **DNS pinning**: the addresses approved by the guard are pinned into the app's
  resolver for that request; other lookups on the request fail closed.
- **Redirects**: followed hop by hop by the harness, each hop re-checked;
  `Cookie` and `Authorization` are dropped when the origin changes.
- **Request hygiene**: ambiguous `Host` / request target, `Content-Length` with
  `Transfer-Encoding`, oversized or malformed bodies → `400` / `413`.
- **Rate cap** and an append-only JSONL traffic log.

![Guardrails](docs/img/guardrails.svg)

## Response headers

Every response carries `X-Sournois-*` headers: transport, HTTP version, duration,
scope decision, result, TLS stack, redirect hops, pinned addresses, and the
error detail when a request fails.

## Limitations

- The mobile transport hooks OkHttp. Apps built on Flutter, Cronet or a custom
  stack need a different transport. iOS (NSURLSession) is not yet validated on a
  real device.
- Apps with root detection or certificate pinning must be running normally on
  the device before the bridge attaches (`--attach`).
- DNS pinning applies to the mobile transport; the cookie-inject proxy and the
  browser transport report `X-Sournois-Pinned: no`.
- Pins apply when a connection is established; pooled connections are reused
  until they close.

## Tests

```bash
source .venv/bin/activate
python -m pytest -q
```

![Tests](docs/img/tests.svg)

Device integration tests run against an app and host you are authorized to test:

```bash
LESOURNOIS_DEVICE=<adb-serial> LESOURNOIS_PACKAGE=com.example.app \
LESOURNOIS_HOST=api.example.com LESOURNOIS_PATH=/v1/status python -m pytest -q
```

Optional: `LESOURNOIS_EXPECT` (expected status, default `200`) and
`LESOURNOIS_UNPINNED_HOST` (host used for the fail-closed check).

## Authorization

Use Le Sournois only against systems you have written permission to test. The
guardrails are part of the tool's design: it is a harness for authorized
security testing, not a scraping, automation or anti-bot tool. Session cookies,
context files and traffic logs contain live credentials; they are written with
owner-only permissions and are excluded by `.gitignore`. Do not commit or share
them.

## License

MIT — see [LICENSE](LICENSE).
