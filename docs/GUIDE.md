# Le Sournois — Usage Guide

The complete walkthrough: from a fresh machine to your first request through a
target app, every command and option, and fixes for common problems. For a short
overview, see the [README](../README.md).

> Use Le Sournois only against systems you have written authorization to test.

**Contents**

1. [Concept](#1-concept)
2. [Requirements](#2-requirements)
3. [Install](#3-install)
4. [Prepare the device](#4-prepare-the-device)
5. [Engagement config](#5-engagement-config)
6. [Quick start: upstream proxy for Burp](#6-quick-start-upstream-proxy-for-burp)
7. [Bridge options in detail](#7-bridge-options-in-detail)
8. [Other modes](#8-other-modes)
9. [Command reference](#9-command-reference)
10. [Response headers](#10-response-headers)
11. [Files Le Sournois writes](#11-files-le-sournois-writes)
12. [Guardrails](#12-guardrails)
13. [Troubleshooting](#13-troubleshooting)
14. [Tests](#14-tests)
15. [Limitations](#15-limitations)

---

## 1. Concept

On many engagements the target app talks to its API without trouble, while the
same request sent from Burp or curl is rejected by the bot-management layer in
front of the API. Le Sournois sends your request through the client the target
already accepts: the app's own `OkHttpClient` on a test device, driven through
Frida. The request then carries the app's real TLS stack and headers.

You still build and modify requests in Burp, ZAP or curl. Le Sournois is only the
transport that carries them the last mile, and every request passes its scope
guard first.

```
Burp / ZAP / curl ──► Le Sournois ──(Frida RPC)──► app's own OkHttp ──► target
                         │
                         └─ scope guard · DNS pinning · rate cap · audit log
```

---

## 2. Requirements

| Requirement | Notes |
|---|---|
| Linux (incl. WSL2) or macOS | Intel and Apple Silicon Macs both work. Native Windows is not supported; use WSL2. |
| Python 3.12+ | Linux: from your package manager. macOS: `brew install python@3.13` (the system `python3` is too old). 3.12, 3.13, 3.14 and 3.15 are supported. |
| Node.js 18+ and npm | Builds the Frida agent. |
| `adb` | Android platform tools. |
| A rooted Android device or emulator | Genymotion, an AVD with root, or a rooted phone. |
| `frida-server` on the device | Same version as the host's Frida (installed by `install.sh`). |
| Burp Suite, ZAP or curl | Your usual tooling. |

---

## 3. Install

### 3.1 System packages

Debian / Kali / Ubuntu:

```bash
sudo apt install python3 python3-venv python3-pip nodejs npm adb git
```

macOS (with [Homebrew](https://brew.sh)):

```bash
brew install python@3.13 node git
brew install --cask android-platform-tools
```

### 3.2 Clone and install

Run these as your normal user. **Do not use `sudo`** for `git clone` or
`./install.sh`.

```bash
git clone https://github.com/HCIBO/le-sournois.git
cd le-sournois
./install.sh
```

`install.sh`:

- refuses to run under `sudo` and checks that the folder and its caches belong
  to you (a common leftover of an earlier `sudo` run), printing the fix if not;
- picks a Python 3.12+ with the `venv` module (preferring 3.13, then 3.12, 3.14,
  `python3`, 3.15) and checks for Node.js 18+;
- recreates `.venv` if it is broken or was made with an unsupported Python;
- creates a virtualenv in `.venv` and upgrades pip;
- installs Le Sournois with its dependencies (including `pytest`) using only
  prebuilt packages for the compiled dependencies, so no compiler or Rust
  toolchain is needed (on Intel Macs this selects slightly older releases of
  `cryptography` and `argon2-cffi-bindings` that still ship Intel builds);
- installs the Frida agent's npm dependencies and builds the agent once, so a
  problem shows up now rather than when you start a bridge;
- links the `le-sournois` command into `~/.local/bin` and, if that folder is not
  on your `PATH` yet, adds it to your shell profile (`~/.zshrc`, `~/.bashrc`,
  `~/.bash_profile` or `~/.profile`).

When it finishes, **open a new terminal** (only needed the first time) and check:

```bash
le-sournois --version
le-sournois devices
```

`le-sournois` now works from any folder, with no virtualenv activation.

To force a specific Python:

```bash
PYTHON=python3.13 ./install.sh
```

### 3.3 Update

```bash
cd le-sournois
git pull
./install.sh
```

### 3.4 Manual install (without install.sh)

Run each line separately:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install --config-settings editable_mode=compat --prefer-binary --only-binary cryptography,bcrypt,argon2-cffi-bindings,brotli,pylsqpack,mitmproxy-rs,mitmproxy-linux,mitmproxy-macos,pyyaml,cffi,markupsafe,greenlet,aioquic,frida,playwright,tornado,zstandard,backports-zstd -e ".[dev]"
cd agent
npm install
cd ..
```

With a manual install, the command is only available while the virtualenv is
active (`source .venv/bin/activate` in every new terminal). Alternatively, run
`./sournois.sh <command>` from the repo folder; it uses `.venv` automatically.

### 3.5 Uninstall

```bash
rm -f ~/.local/bin/le-sournois
rm -rf le-sournois                 # the cloned folder, including .venv
rm -rf ~/.le-sournois              # proxy certificates (see section 11)
rm -rf ~/.cache/le-sournois        # built Frida agent
```

Optionally remove the `export PATH="$HOME/.local/bin:$PATH"` line that
`install.sh` added to your shell profile.

### 3.6 Browser transport (optional)

Only needed for `--via browser` and `acquire browser`:

```bash
.venv/bin/playwright install chromium
```

---

## 4. Prepare the device

### 4.1 Check that adb sees it

```bash
adb devices
le-sournois devices
```

Example output: `[android-emulator] 127.0.0.1:5555 (Phone)`. The value between
the brackets and the name (`127.0.0.1:5555`) is the device id used by `--device`.

### 4.2 Install frida-server

The device's `frida-server` must have exactly the same version as the host's
Frida:

```bash
.venv/bin/frida --version                 # e.g. 17.31.1
adb shell getprop ro.product.cpu.abi      # e.g. arm64-v8a or x86_64
```

Download `frida-server-<version>-android-<arch>.xz` from the
[Frida releases page](https://github.com/frida/frida/releases)
(`arm64-v8a` → `arm64`, `x86_64` → `x86_64`, `armeabi-v7a` → `arm`), then:

```bash
xz -d frida-server-*-android-*.xz
adb push frida-server-*-android-* /data/local/tmp/frida-server
adb shell "su 0 chmod 755 /data/local/tmp/frida-server"
```

On some devices `su` takes no user argument; use `su -c "..."` instead.

### 4.3 Start frida-server

Start it detached from a root shell:

```bash
adb shell
su 0
setsid /data/local/tmp/frida-server &
exit
exit
```

Confirm from the host:

```bash
.venv/bin/frida-ps -U | head
```

A process list means Frida is connected. A version-mismatch error means the
device `frida-server` and the host Frida differ.

### 4.4 The target app

- Install the app on the device and find its package name, for example with
  `adb shell pm list packages | grep -i <name>`.
- If the app has root detection or certificate pinning that stops it from
  working on a test device, start it in a working state first (for example
  with your own instrumentation), then use `--attach` (section 7).

---

## 5. Engagement config

Every command reads a YAML config. Two starting points ship with the repo; copy
one to `scope.yaml` and set `engagement` to name your authorization.

**Only the hosts you list** — `scope.example.yaml`:

```bash
cp scope.example.yaml scope.yaml
```

```yaml
authorized: true
engagement: "ACME mobile pentest - SOW-2026-001"
scope:
  allow:
    - "*.example.com"
    - "*.example.net"
  deny:
    - "admin.example.com"
rate:
  per_host_rps: 5
  global_rps: 20
context_store: ".sournois/jar.json"
```

**All of the app's traffic, scope decided later** — `scope.all-traffic.example.yaml`:

```bash
cp scope.all-traffic.example.yaml scope.yaml
```

```yaml
authorized: true
engagement: "ACME mobile pentest - SOW-2026-001"
scope:
  allow:
    - "*"
  deny: []
rate:
  per_host_rps: 5
  global_rps: 20
context_store: ".sournois/jar.json"
```

With `allow: ["*"]` every public host the app talks to goes through. Internal
addresses (loopback, private ranges, link-local, cloud metadata) are still
refused unless `allow_internal: true`, and the rate cap still applies. When you
know your scope, replace `*` with the in-scope patterns and restart the bridge.

### All keys

| Key | Default | Meaning |
|---|---|---|
| `authorized` | `false` | Must be `true`, or nothing starts. Set it only for a target you are authorized to test. |
| `engagement` | — | Required. Program or SOW reference. |
| `scope.allow` | `[]` | Shell-glob host patterns (`*.example.com`, `api.example.com`). Empty or `["*"]` allows every public host. |
| `scope.deny` | `[]` | Patterns that are always refused, even when `allow` is `*`. |
| `rate.per_host_rps` | `5` | Requests per second per host. |
| `rate.global_rps` | `20` | Requests per second in total. |
| `context_store` | `""` | Path of the context jar. Its folder also receives the traffic log and the Burp import file. Use a relative path such as `.sournois/jar.json`. |
| `allow_internal` | `false` | `true` only for an internal-network engagement. |

`scope.yaml` and `scope-*.yaml` are in `.gitignore`; keep them out of public
repos.

---

## 6. Quick start: upstream proxy for Burp

This is the recommended mode: you set Le Sournois once as Burp's upstream proxy,
then Proxy, Repeater and Intruder work as usual and in-scope requests are
executed by the app.

**1. Start the bridge.** No domain is needed:

```bash
le-sournois bridge -c scope.yaml --package com.example.app --upstream
```

The app is spawned on the device. Wait for:

```
[bridge] app OkHttpClient captured — transport ready

[le-sournois] upstream proxy on 127.0.0.1:8899  (mode=clean, follow-redirects=True)
```

If you see `no app client captured yet`, use the app on the device so it makes
one request (open any screen that loads data). The client is captured on the
first request.

**2. Point Burp at it.** Burp → **Settings → Network → Connections → Upstream
proxy servers → Add**:

![Burp upstream proxy rule](img/SS1.png)

| Destination host | Proxy host | Proxy port |
|---|---|---|
| one rule per scope pattern (e.g. `*.example.com`), or `*` with the all-traffic config | `127.0.0.1` | `8899` |

Or import the generated file: Burp → **Settings → User settings → Import** →
`.sournois/burp-upstream.json` (the bridge prints the full path). It contains one
rule per `scope.allow` pattern, so other hosts keep going direct.

**3. Use Burp normally.** Each request routed through the rule is executed by the
app and returns the real response, with `X-Sournois-*` headers added
(section 10). Every request is also printed in the bridge terminal.

**4. Stop** with `Ctrl-C`. The app that the bridge spawned is stopped too.

### Optional domain

You can add a host after `bridge`:

```bash
le-sournois bridge api.example.com -c scope.yaml --package com.example.app --upstream
```

It only changes two things: the bridge checks that host against your scope at
start-up, and the live `[traffic]` log in the terminal shows only that host's
requests. Without it, all of the app's requests are shown.

---

## 7. Bridge options in detail

```
le-sournois bridge [domain] -c CONFIG [--via mobile|browser] [--package PKG]
                   [--device ID] [--port N] [--bind ADDR] [--mode clean|app]
                   [--attach] [--no-follow] [--upstream] [--burp-host HOST]
                   [--headful]
```

| Option | Default | What it does |
|---|---|---|
| `domain` | — | Mobile: optional, see above. Browser: required, the site to open. |
| `-c, --config` | — | Engagement config (required). |
| `--via` | `mobile` | `mobile`: through the app's OkHttp. `browser`: through a Chromium session. |
| `--package` | — | Mobile: the app's package name (required for mobile). |
| `--device` | first device | Device id from `le-sournois devices`, when several are connected. |
| `--port` | `8899` | Listen port. |
| `--bind` | `127.0.0.1` | Listen address. Keep it local; use another address only if Burp runs on a different machine, and only on a trusted network. |
| `--upstream` | off | Mobile: act as an upstream proxy for Burp/ZAP and write the Burp import file. Without it, the bridge is a plain HTTP endpoint (section 8.1). |
| `--burp-host` | `127.0.0.1` | With `--upstream`: the proxy host written into the Burp import file, for when Burp reaches the bridge through another address. |
| `--mode` | `clean` | `clean`: a fresh OkHttp client; raw responses, you control every header. `app`: the app's own client, including its cookie jar and interceptors (useful when the app signs or authenticates requests). |
| `--attach` | off | Attach to the app that is already running instead of spawning a new one. The bridge does not stop an attached app on exit. |
| `--no-follow` | off | Return redirects (3xx) as they are. By default, `clean` mode follows redirects inside the harness and re-checks every hop against the scope. |
| `--headful` | off | Browser: show the Chromium window. |

**WSL + Burp on Windows:** with the default `--bind 127.0.0.1`, Burp on Windows
reaches the bridge in WSL2 at `127.0.0.1:<port>` through WSL's localhost
forwarding.

**Several apps or bridges at once:** give each its own `--port`.

---

## 8. Other modes

### 8.1 Direct bridge

Without `--upstream` the bridge is a plain HTTP endpoint; useful for a single
Repeater tab or curl:

```bash
le-sournois bridge -c scope.yaml --package com.example.app
curl -i http://127.0.0.1:8899/v1/status -H 'Host: api.example.com'
```

The `Host` header names the real target. In Burp Repeater: target `127.0.0.1`,
port `8899`, HTTPS off, keep the real `Host` header.

### 8.2 Browser transport

For web targets, requests run inside a live Chromium page. Install Chromium once
(section 3.6), then:

```bash
le-sournois bridge www.example.com -c scope.yaml --via browser --headful
```

Complete the site's check in the window once; requests then run inside that page.
The browser transport handles one request at a time and some sites re-check
repeated automated requests, so use it for short sessions. `--upstream` is
mobile-only.

### 8.3 Cookie-inject proxy

A lightweight option that replays a captured session's cookies and User-Agent.
It uses Python's TLS stack, so it only helps where the decision is based on
cookies:

```bash
le-sournois acquire browser app.example.com -c scope.yaml   # opens Chromium, stores the session
le-sournois contexts -c scope.yaml                          # lists stored sessions and their expiry
le-sournois proxy -c scope.yaml --port 8888                 # Burp upstream proxy → 127.0.0.1:8888
```

---

## 9. Command reference

| Command | Purpose |
|---|---|
| `le-sournois --version` | Print the version. |
| `le-sournois devices` | List the devices Frida can reach. |
| `le-sournois bridge ...` | Start a bridge (sections 6–8). |
| `le-sournois acquire browser\|mobile DOMAIN -c CONFIG` | Capture a session context into the jar. Options: `--url URL` (page to load, default `https://<domain>/`), `--headless` (browser), `--package`, `--device` (mobile). |
| `le-sournois contexts -c CONFIG` | Show the stored contexts. |
| `le-sournois proxy -c CONFIG [--port 8888] [extra ...]` | Run the cookie-inject upstream proxy; `extra` arguments are passed to `mitmdump`. |

Every command accepts `-h` / `--help`.

---

## 10. Response headers

Every response returned by Le Sournois carries diagnostics:

| Header | Meaning |
|---|---|
| `X-Sournois-Transport` | Which client executed the request (e.g. `MOBILE/OkHttp`). |
| `X-Sournois-Http` | Negotiated HTTP version (`h2`, `http/1.1`). |
| `X-Sournois-TLS` | The TLS stack used (`app-network-stack`). |
| `X-Sournois-Scope` | `ALLOWED`, or `BLOCKED:<reason>`. |
| `X-Sournois-Result` | `SUCCESS`, `ERROR` or `REFUSED`. |
| `X-Sournois-Pinned` | Host → approved IP(s) the request was pinned to. |
| `X-Sournois-Hops` | Redirect status codes followed, if any. |
| `X-Sournois-Duration` | Round-trip time. |
| `X-Sournois-ErrorDetail` | On a `502`: the underlying error. |

Status codes produced by Le Sournois itself: `451` out of scope or internal
address, `400` malformed request, `413` body too large, `429` rate cap reached,
`502` the request failed inside the app.

---

## 11. Files Le Sournois writes

| Path | Content |
|---|---|
| `<context_store folder>/bridge_traffic.jsonl` | Append-only log of every request (time, method, URL, status, scope decision). |
| `<context_store folder>/burp-upstream.json` | Burp import file, written by `--upstream`. |
| `<context_store>` (e.g. `.sournois/jar.json`) | Sessions captured by `acquire`. |
| `~/.le-sournois/mitm/` | Certificates of the local upstream proxy. |
| `~/.cache/le-sournois/` | The built Frida agent (rebuilt automatically when the agent or Frida changes). |
| `~/.local/bin/le-sournois` | Command link created by `install.sh`. |

The `context_store` folder and `~/.le-sournois` are created owner-only (`0700`),
the log and the jar owner-only (`0600`). They can contain live session data: do not commit or share them (`.sournois/` is in `.gitignore`).

---

## 12. Guardrails

Every transport goes through one scope guard:

- **Authorization gate**: no start without `authorized: true` and an `engagement`.
- **Host normalization** before any decision (case, port, trailing dot, IPv6
  brackets, IPv4-mapped IPv6, legacy IPv4 forms such as `0x7f.1`); malformed
  hosts are rejected.
- **Allowlist / denylist**: out of scope → `451`.
- **Internal address block**: hosts resolving to loopback, private, link-local,
  CGNAT or metadata ranges are refused unless `allow_internal: true`.
- **DNS pinning**: the addresses approved by the guard are pinned into the app's
  resolver for that request; other lookups on the request fail closed.
- **Redirects**: followed hop by hop by the harness, each hop re-checked;
  `Cookie` and `Authorization` are dropped when the origin changes.
- **Request hygiene**: ambiguous `Host` / request target, `Content-Length` with
  `Transfer-Encoding`, oversized or malformed bodies → `400` / `413`.
- **Rate cap** and an append-only traffic log.

---

## 13. Troubleshooting

### Install

| Symptom | Fix |
|---|---|
| `le-sournois: command not found` right after `install.sh` | Open a new terminal (the PATH change applies to new terminals), or run `export PATH="$HOME/.local/bin:$PATH"`. |
| `le-sournois: command not found` after a manual install | Run `source .venv/bin/activate` in that terminal, or use `./sournois.sh <command>`. |
| `install.sh`: `files in this folder belong to another user` | The repo was cloned or installed with `sudo`. Run the `sudo chown -R ...` command it prints, then `./install.sh` without sudo. |
| `Cannot update time stamp of directory 'le_sournois.egg-info'` | Same cause: root-owned files. `sudo chown -R "$(id -un)" .` in the repo folder, then `./install.sh`. |
| `install.sh`: `do not run install.sh with sudo` | Run it as your normal user. |
| `error: externally-managed-environment` | pip ran outside the virtualenv. Use `./install.sh`, or create and activate `.venv` first. |
| `ensurepip is not available` / virtualenv creation fails | Debian/Kali/Ubuntu: `sudo apt install python3-venv`. macOS: `brew install python`. Then `./install.sh`. |
| `Rust not found` / `building cryptography` / `error: metadata-generation-failed` | pip tried to compile a dependency. Run `./install.sh` again: it installs prebuilt packages only. For a manual install, use the `pip install` line from section 3.4 exactly. |
| `Permission denied` under `~/Library/Caches`, `~/.cache`, `~/.npm` or `~/.local` | Left over from an earlier `sudo` run. `install.sh` prints the exact `sudo chown -R ...` command; run it, then `./install.sh`. |
| `Python 3.12+ with the venv module is required` | Linux: `sudo apt install python3 python3-venv`. macOS: `brew install python@3.13`. Then `./install.sh`. |
| `Node.js 18+ is required` | Install a current Node.js (`sudo apt install nodejs npm` / `brew install node`). On older Debian/Ubuntu, use NodeSource or `nvm`. |
| `the Frida agent did not build` | Delete `agent/node_modules` and run `./install.sh` again. |
| `another le-sournois is earlier on your PATH` | An older copy is installed elsewhere; remove it, or call `~/.local/bin/le-sournois` directly. |

### Device and Frida

| Symptom | Fix |
|---|---|
| `no devices: adb is not installed` | Install adb (`sudo apt install adb` / `brew install --cask android-platform-tools`). |
| `no devices: start the emulator ...` | Check `adb devices`; start the emulator or connect and authorize the phone. |
| Frida version mismatch | Use the `frida-server` that matches `.venv/bin/frida --version` (section 4.2). |
| `spawn`/`attach` fails on an emulator | Start `frida-server` detached (`setsid`) from a root shell. |
| `<package> is not running — launch it on the device first` | With `--attach`, open the app on the device before starting the bridge. |
| `no app client captured yet` | Use the app so it makes one request, then retry. |
| App closes or shows no traffic | Root detection or certificate pinning. Get the app running normally first, then use `--attach`. |

### Bridge and Burp

| Symptom | Fix |
|---|---|
| `refusing to start: set authorized: true` | Set `authorized: true` in the config. |
| `refusing to start: engagement ... is required` | Fill in `engagement`. |
| `refusing: cannot listen on 127.0.0.1:8899` | Another program (often a previous bridge) uses the port. Stop it, or pass `--port <n>` and use that port in Burp. |
| `refusing: <host> -> out-of-scope` | The host is not in `scope.allow`, or is in `scope.deny`. |
| `refusing: <host> -> resolves-to-internal-ip` | The host resolves to a private or loopback address. Use `allow_internal: true` only for internal engagements. |
| `--via browser needs the site to open` | Add the site: `le-sournois bridge www.example.com -c scope.yaml --via browser`. |
| `502` with an interceptor exception in `X-Sournois-ErrorDetail` | An app interceptor turned the response into an exception. Use `--mode clean`. |
| Many `451` responses for Firebase/analytics hosts | Your Burp upstream rule is `*`. Limit it to your target patterns so unrelated traffic goes direct. |
| `429` responses | The rate cap was reached; raise `rate.*` in the config if your authorization allows it. |

---

## 14. Tests

```bash
.venv/bin/python -m pytest -q
```

Device integration tests run against an app and host you are authorized to test:

```bash
LESOURNOIS_DEVICE=<device-id> \
LESOURNOIS_PACKAGE=com.example.app \
LESOURNOIS_HOST=api.example.com \
LESOURNOIS_PATH=/v1/status \
.venv/bin/python -m pytest -q
```

Optional: `LESOURNOIS_EXPECT` (expected status, default `200`) and
`LESOURNOIS_UNPINNED_HOST` (a host used for the fail-closed check).

---

## 15. Limitations

- The mobile transport hooks OkHttp. Apps built on Flutter, Cronet or a custom
  network stack need a different transport.
- iOS (NSURLSession) is not yet validated on a real device.
- Apps with root detection or certificate pinning must be running normally before
  the bridge attaches (`--attach`).
- DNS pinning applies to the mobile transport; the cookie-inject proxy and the
  browser transport report `X-Sournois-Pinned: no`.
- Pins apply when a connection is established; pooled connections are reused
  until they close.
