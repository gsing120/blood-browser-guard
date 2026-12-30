<!-- DRAFT ONLY — DO NOT FILE WITHOUT GURVIR'S EXPLICIT APPROVAL -->

# Upstream Issue Draft #1: First-Class `storageState` / Profile Persistence & Post-Secret Session Export

- **Target repository:** `context-dot-dev/blood-browser`
- **Status:** **LOCAL DRAFT ONLY — NOT FILED** (requires Gurvir's explicit approval before submission)
- **Measured on:** Blood Browser `0.1.12` (`Linux x86_64`)

---

## Title

`feat: Playwright-compatible --storage-state import/export and safe post-login session persistence (cookies + localStorage + sessionStorage)`

## Summary

Today in Blood Browser `0.1.12`, persisting an authenticated session across runs has three gaps that prevent modern web logins (SPAs, JWT-in-`localStorage`, multi-origin OAuth) from surviving across CLI or `run` invocations:

1. **`--cookie-jar` drops `localStorage` and `sessionStorage`:** Verified on `0.1.12` against a local test page setting both an `HttpOnly` cookie and `localStorage`/`sessionStorage` tokens — the cookie persists across runs, while `localStorage` and `sessionStorage` return `null` on the next invocation.
2. **`serve --cdp --user-data-dir=DIR` writes plaintext `blood-storage.json` and drops session cookies & `sessionStorage`:** Verified on `0.1.12`: `--user-data-dir` persists only non-session cookies and `localStorage` to plaintext `blood-storage.json` (no `0600`/encryption guarantee, and omits session cookies and `sessionStorage`).
3. **`run --secret NAME=ORIGIN` cannot export a logged-in session:** After `page.fill({selector, secret})`, Blood Browser's anti-exfiltration taint disables `page.evaluate()` (`exit 2: evaluate: Images and arbitrary scripts are disabled in a browser that used a secret. Start a clean session.`), `page.cookies({action: "list"})` intentionally omits values, and `run` does not accept `--cookie-jar`, `--proxy`, or `--user-data-dir`.
4. **`serve --cdp` with `BLOOD_BROWSER_TOKEN` blocks private-IP `--proxy-server` hosts:** When `BLOOD_BROWSER_TOKEN` is set and `--proxy-server` resolves to a private/RFC2544 IP (e.g. corporate/sandbox egress proxy `198.19.0.1`), `Page.navigate` to public HTTPS origins (`https://example.com/`, `https://httpbin.org/...`) fails with `net::ERR_BLOCKED_BY_CLIENT` unless `--allow-private-networks` is also passed (unlike CLI `render --proxy` and HTTP `serve`, which exempt the configured proxy peer without exposing private target destinations).

## Minimal Reproduction (Synthetic Local Server, Blood Browser `0.1.12`)

```bash
# 1. --cookie-jar loses localStorage and sessionStorage across runs:
blood-browser render --allow-private-networks --cookie-jar /tmp/jar.json \
  http://127.0.0.1:<port>/spa-login
blood-browser eval --allow-private-networks --cookie-jar /tmp/jar.json \
  http://127.0.0.1:<port>/spa-dashboard \
  "JSON.stringify({ls: localStorage.getItem('auth_jwt'), ss: sessionStorage.getItem('tab_csrf')})"
# Observed: {"ls":null,"ss":null} (cookies persist, storage is lost)

# 2. run --secret cannot export session or run behind an egress proxy:
DEMO_PASS=demo blood-browser run --secret DEMO_PASS=http://127.0.0.1:<port> --cookie-jar /tmp/jar.json script.js
# Observed exit 2: Unknown option --cookie-jar
# And inside `run` after page.fill({secret: "DEMO_PASS"}):
# page.evaluate(...) -> exit 2: Images and arbitrary scripts are disabled in a browser that used a secret. Start a clean session.
```

## Proposed Upstream Design

1. Add Playwright-compatible `--storage-state-in FILE` and `--storage-state-out FILE` (JSON `{"cookies": [...], "origins": [{"origin": "...", "localStorage": [...], "sessionStorage": [...]}]}`) supported on `render`, `eval`, `run`, and `serve`.
2. Write `--storage-state-out` atomically with `0o600` permissions (and warn about pre-alpha unaudited TLS when storing session credentials).
3. Allow `run --secret NAME=ORIGIN --storage-state-out FILE` to persist the resulting authenticated session directly from the browser engine after login completes, **without** relaxing the in-session `page.evaluate` taint guard.
4. Support `--proxy` (or env proxy opt-in) on `blood-browser run` so secret-grant login scripts work behind corporate/sandbox egress proxies, and exempt the explicitly configured `--proxy-server` peer IP from `serve --cdp`'s private-destination SSRF check so callers do not need `--allow-private-networks` just to reach public HTTPS sites through an internal egress proxy.
