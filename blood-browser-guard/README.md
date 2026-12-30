# blood-browser-guard

**Blood Browser, safe and cached by default.** Blocks `file://`, SSRF and secret leaks, caches repeat pages (`<2 ms` on typical pages), kills 30-second settle hangs, and replaces 5 separate extraction runs with 1 render (`4.3x–4.9x` faster).

Zero third-party runtime dependencies — Python 3.9+ stdlib only, MIT licence.

> **Security Notice:** [Blood Browser](https://github.com/context-dot-dev/blood-browser) (`v0.1.12`) is pre-alpha with an **unaudited TLS stack**. Session cookies, `localStorage` JWTs, and `sessionStorage` tokens are **equivalent to passwords**. Recommend **throwaway or low-value test accounts only** until upstream completes an independent TLS security audit. See [`SECURITY.md`](SECURITY.md).

## Why It Exists

Empirical measurements on raw Blood Browser `0.1.12` showed:
- `blood-browser text file:///etc/hosts` exits `0` and returns local file contents.
- `blood-browser text http://127.0.0.1:<port>/` and unauthenticated `blood-browser serve` fetch local loopback services.
- `blood-browser` ignores `https_proxy`/`http_proxy` (failing with TLS errors behind egress proxies), while `blood-browser.sh serve` fails with `unexpected argument '--proxy'`.
- Repeat fetches pay full network RTT every time (`1.1–4.9 s`), heavier pages like Wikipedia can hang for the full 30-second default timeout after the HTML finishes downloading at `1.19 s`, and fetching `markdown + html + text + links + metadata` takes 5 separate network renders.

## What `blood-browser-guard` Provides

- **Default-on safety gate (`fetch` preflight + standalone `gate` scanner)** — scored `0–100` (`skill-scan` style) with file/line/target evidence. Blocks `file://`, `data:`, `javascript:`, `ftp://`, loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`, `localhost`), RFC1918, RFC6598 CGNAT (`100.64.0.0/10`), cloud metadata (`169.254.169.254`, `metadata.google.internal`), `.local`/`.internal`, non-standard IPv4 literals (`2130706433`, `0x7f000001`), embedded URL credentials, secret query params, sensitive auth headers, risky CLI flags (`--insecure`, `--secret`, `--allow-private-networks`, `--cookie`), risky JS/eval patterns (`BG-JS-001..009`), and hidden bidi/zero-width Unicode (`BG-UNI-001`). Supports `--urls-from`, directory scanning, and optional `--with-skill-scan` integration.
- **Content-addressed atomic disk cache (`cache`)** — SHA-256 of canonical URL + render options; atomic `0o600` temp-file + `os.replace`; configurable TTL; proxy URLs and credentials are strictly excluded (enforced by `@ensures` runtime contracts).
- **One-render multi-output** — fetches `markdown,html,text` (+ optional `screenshot`) in 1 network render and derives `links`, `metadata`, `tables`, and `headings` locally via stdlib `html.parser`.
- **Adaptive & explicit fetch profiles** — `static`, `fast`, `balanced`, `full`, and `auto` (starts with `fast` at 10 s timeout, escalates to `static` on timeout/cutoff).
- **URL deduplication, bounded concurrency queue, and transient retry/backoff** — canonicalizes and deduplicates duplicate URLs before dispatch; retries only transient errors (`timeout`, `proxy_failed`, `dns_failed`, `connect_failed`, HTTP 502/503/504) and fails fast on 4xx or gate blocks.
- **Warm `serve` pool + CLI fallback (`pool`)** — manages `blood-browser serve --warm-workers`, injects `proxy`/`no_proxy` into JSON payloads, bypasses egress proxy for loopback `127.0.0.1`, and falls back cleanly to CLI if `serve` is unavailable.
- **Proxy credential hygiene baked in** — reads `https_proxy`/`http_proxy`/`no_proxy` automatically, never breaks when proxy is unset, and redacts `user:pass@` from receipts, cache, and errors.
- **Companion tool dispatch** — dispatches `benchmark` (`bench`), `diff` (`watch`), and `extract` when companion tools are present/installed.

## Quickstart

```bash
# 1. Verify binary, proxy hygiene, serve readiness, cache, and safety gate
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard doctor --json

# 2. One-render multi-output fetch with JSON timing receipt
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard fetch https://example.com \
  --outputs markdown,html,text,links,metadata --json

# 3. Fast static profile for documentation/articles (skips JS & CSS)
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard fetch https://docs.python.org/3/ \
  --profile static --outputs markdown,links,headings --json

# 4. Static safety gate on URLs, scripts/directories, or CLI args (fails closed: exit 1)
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard gate https://example.com --json
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard gate http://127.0.0.1:9222/ file:///etc/hosts --json
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard gate --script ./eval-task.js --with-skill-scan --json

# 5. Cache and warm serve pool management
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard cache stats
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard pool start --workers 4
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard pool stop
```

## Honest Benchmarks (Same Machine, Same URLs)

Independently measured in Stage 4 on `Linux-7.0.0-58-generic-x86_64`, Python `3.12.3`, Blood Browser `0.1.12` through the configured egress proxy. Cached timings include full end-to-end `fetch_urls` overhead (safety gate + canonicalization + SHA-256 key + disk read + JSON parse). Raw arrays saved in [`../receipts/stage4-benchmark.json`](../receipts/stage4-benchmark.json) and [`../receipts/stage4-benchmark-extra.json`](../receipts/stage4-benchmark-extra.json).

| Workload | Target | Raw Blood Browser CLI (p50) | `blood-browser-guard` (p50) | Honest Notes / Trade-Offs |
|---|---|---:|---:|---|
| **Cached repeat** (`auto`, `n=3`) | `https://example.com` | 1,098.2 ms | **0.54 ms** | Full end-to-end cached `fetch_urls` (`md_bytes` 1,343 B) |
| **Cached repeat** (`auto`, `n=3`) | `https://docs.python.org/3/` | 3,065.4 ms | **0.78 ms** | Full end-to-end cached `fetch_urls` (`md_bytes` 5,717 B) |
| **Cached repeat** (`static`, `n=2`) | `https://en.wikipedia.org/wiki/HTTP` | 4,885.0 ms (30.0 s hang in 2/3 Stage 1 probes) | **9.37 ms** | Local read/parse of 671 KB HTML + 162 KB md (`auto` cached p50: 37.6 ms, max 69.1 ms) |
| **5 outputs** (`markdown,html,text,links,metadata`) | `https://example.com` | 5,512.0 ms (5 calls) | **1,288.9 ms** (1 call, **4.28x**) | Same `md_bytes` (1,343 B); 1.17x a single raw render |
| **5 outputs** (`markdown,html,text,links,metadata`) | `https://docs.python.org/3/` | 15,119.2 ms (5 calls) | **3,100.6 ms** (1 call, **4.88x**) | 95 links + full metadata from 1 render; 1.01x a single raw render |
| **Cold `static` profile** (`n=3`) | `https://docs.python.org/3/` | 3,065.4 ms (default) | **803.9 ms** (**3.81x**) | Trade-off: `md_bytes` 7,334 B vs 5,717 B (CSS-hidden text included) |
| **Cold `static` profile** (`n=2`) | `https://en.wikipedia.org/wiki/HTTP` | 4,885.0 ms (default; 30 s hang in Stage 1) | **1,251.4 ms** (**3.90x**) | Trade-off: `md_bytes` 162,068 B vs 108,987 B; 0 hangs |
| **Cold `auto` profile** (`n=2`) | `https://en.wikipedia.org/wiki/HTTP` | 4,885.0 ms | **1,844.7 ms** (**2.65x**) | Runs JS + CSS, caps timeout at 10 s (`md_bytes` 129,235 B) |
| **Cold `auto` profile** (`n=3`) | `https://example.com` | 1,098.2 ms | **1,326.6 ms** (**no speedup**) | Proxy+TLS+origin RTT bound (`md_bytes` 1,343 B) |
| **Cold `auto` profile** (`n=3`) | `https://docs.python.org/3/` | 3,065.4 ms | **2,995.9 ms** (**parity**) | Proxy+origin + 1 pending subresource bound (`md_bytes` 5,717 B) |
| **URL deduplication** (3 duplicates) | `https://example.com` x3 | 3 fetches | **1 fetch** (`deduped: 2`, 820.6 ms) | Eliminates duplicate network/proxy traffic |

### What Did NOT Get Faster (and Honest Limits)

- **Cold single-URL JS-enabled fetches** (`example.com`, `docs.python.org/3/` under `auto`) remain bound by egress proxy + TLS + origin RTT (~1–3 s); `blood-browser-guard` does not claim to speed up cold network RTT.
- **Warm `serve` vs CLI** saves ~3.6 ms of OS exec overhead per call (measured in Stage 1: `2.27 ms` vs `5.84 ms` on literal HTML). On single remote fetches, network jitter swamps that 3.6 ms; `serve` pays off for local HTML jobs and concurrent batches (2 live URLs completed in `1,104 ms` wall time via `ServePool`).
- **`static` profile content trade-off:** blocking JS/CSS changes extracted size (`example.com` drops `1,343 B → 157 B` because inline JS renders copy; `docs.python.org/3/` and Wikipedia grow because CSS `display:none` nodes are included).
- **Static preflight limits:** `gate` cannot prevent server-side HTTP 302 redirects to internal IPs or post-preflight DNS rebinding; use host egress controls as the network backstop.

## Persistent Login Profiles (Encrypted At Rest, `0600`)

`blood-browser-guard` adds multi-origin persistent login profiles (`cookies` + `localStorage` + `sessionStorage`) using authenticated ephemeral loopback CDP (`BLOOD_BROWSER_TOKEN`, zero `--user-data-dir` plaintext files on disk):

- **Encrypted at rest (`AES-256-GCM` + `scrypt`, profile-bound AAD):** Stored outside the repo (`~/.local/share/blood-browser-guard/profiles/<name>.bbprofile.enc`) with atomic `0o600` permissions (`0o700` dir) and zero plaintext cookie/storage values on disk or in receipts.
- **Bidirectional import/export:** Playwright `storageState` JSON, Netscape cookie files (`#HttpOnly_` supported, with explicit loss warnings for storage/SameSite/Partitioned), and Blood Browser `--cookie-jar` JSON. Plaintext export fails closed without `--allow-plaintext-export`.
- **Origin-pinned `--secret` login helper:** Credential fills accept environment variables or Freedesktop Secret Service (`secret-tool`) grants ONLY — never plaintext passwords in recipe files or CLI arguments. Verifies live `location.origin == grant.origin` over CDP immediately before every fill and aborts closed on cross-origin redirect.
- **Session health check (`profile check`):** Audits per-origin cookie expiry and runs a live CDP logged-in probe (`healthy` exit `0`, `relogin_required` exit `1`, `probe_error` exit `2` — no silent failures).
- **Cache isolation:** `fetch --auth-profile <NAME>` unconditionally enforces `no_cache=True` and never reads from or writes to `DiskCache`.

```bash
# 1. Login once with origin-pinned env grants (synthetic demo only)
export BLOOD_GUARD_PROFILE_KEY="your-local-master-passphrase"
export DEMO_USER="synth_demo_user"
export DEMO_PASS="synth_demo_pass_999"
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard profile login demo \
  --url http://127.0.0.1:8080/login \
  --secret DEMO_USER=http://127.0.0.1:8080 \
  --secret DEMO_PASS=http://127.0.0.1:8080 \
  --fill-secret '#username=DEMO_USER' --fill-secret '#password=DEMO_PASS' \
  --submit-selector '#login-btn' --wait-selector '#logged-in' \
  --allow-private --json

# 2. Fetch authenticated pages across restarts (no_cache enforced)
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard fetch \
  http://127.0.0.1:8080/dashboard --auth-profile demo --allow-private --json

# 3. Check session health (per-origin expiry + live logged-in probe)
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard profile check demo --allow-private --json

# 4. Run honest synthetic + public compatibility matrix
PYTHONPATH=blood-browser-guard python3 -m blood_browser_guard profile matrix
```

### Honest Compatibility Matrix & Known Limitations

Measured on synthetic local auth servers and public test endpoints (`httpbin.org`, `example.com`) only — zero real accounts:

- **Supported (`PASS`):** `HttpOnly` cookie form logins, SPA `localStorage` + `sessionStorage` early hydration before inline boot scripts, multi-origin OAuth redirect chains, `SameSite=Strict`/`Lax`/`None; Secure` + CHIPS `Partitioned` cookies on trustworthy origins (`127.0.0.1` / HTTPS), Playwright `storageState` & Netscape cookie import/export, origin-pinned redirect-trap abort (`0` bytes leaked), live session health + revocation detection, and public HTTPS `httpbin.org` cookie persistence + redirect chains + `example.com` web storage restore (note: behind a private-IP egress proxy such as RFC 1918 / `198.19.0.1`, upstream Blood Browser `0.1.12` `serve --cdp` with `BLOOD_BROWSER_TOKEN` requires explicit `--allow-private-proxy` opt-in).
- **Unsupported / Expected Failures (`EXPECTED_UNSUPPORTED`):**
  - **WebAuthn / Passkeys:** `window.PublicKeyCredential` is `undefined` in Blood Browser `0.1.12`.
  - **Bot / WAF / CAPTCHA challenges (Cloudflare Turnstile, Akamai, DataDome, anti-bot SSO):** `User-Agent` advertises `blood-browser/0.1`, `V8-Version` is `0`, `navigator.webdriver` is `true` in `serve --cdp` mode, and the unaudited TLS stack has a non-Chromium JA3/JA4 fingerprint. Bot checks will trigger and are never bypassed.
  - **IndexedDB-only auth sessions:** `window.indexedDB` exists, but v1 profiles persist cookies + `localStorage` + `sessionStorage` only.
  - **Netscape export format:** Inherently drops `localStorage`, `sessionStorage`, `SameSite`, and `Partitioned` attributes (explicit warnings emitted).
  - **Device/TLS/IP-bound sessions (DBSC, mTLS):** Cannot be transferred across browsers or networks.

## Trust-Boundary Contracts

Plain-English contracts lint-verified with `rattle-kit lint` (`0 errors, 0 warnings`) and backed by `@requires`/`@ensures` runtime guards:
- [`contracts/blood-gate-policy.md`](contracts/blood-gate-policy.md)
- [`contracts/cache-key-sanitization.md`](contracts/cache-key-sanitization.md)
- [`contracts/login-profile-secrets.md`](contracts/login-profile-secrets.md)

## Running Tests

```bash
cd blood-browser-guard
python3 -m unittest discover -s tests -v
```

## Contributing

See [`GOOD-FIRST-ISSUES.md`](GOOD-FIRST-ISSUES.md) and [`SECURITY.md`](SECURITY.md).

## Licence

MIT. See [`LICENSE`](LICENSE). Not affiliated with `context-dot-dev` / Blood Browser.
