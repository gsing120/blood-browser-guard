# Security Policy — `blood-browser-guard`

## Pre-Alpha Engine Warning

`blood-browser-guard` wraps [Blood Browser](https://github.com/context-dot-dev/blood-browser) (`v0.1.12`), which is **pre-alpha software with an unaudited TLS implementation**.

- **Session cookies, `localStorage` JWTs, and `sessionStorage` tokens are credentials.** Use persistent login profiles strictly for **synthetic test servers and throwaway or low-value accounts only** until upstream completes an independent TLS security audit.
- `blood-browser-guard` blocks `file://`, loopback/RFC1918/CGNAT/link-local/metadata IPs, embedded URL credentials, secret query parameters, sensitive HTTP headers, risky Blood Browser flags, plaintext passwords in login recipes, and dangerous eval JS patterns **by default**.

## Persistent Login Profile Security Controls

- **Encrypted at rest (`AES-256-GCM` + `scrypt`):** Profile files (`*.bbprofile.enc`) are stored outside the git repo (`~/.local/share/blood-browser-guard/profiles`, mode `0o700`) with atomic `0o600` permissions, unique salt/nonce per write, and profile-name-bound AAD. Symlinks and loose permissions (`mode & 0o077 != 0`) are refused. Fails closed if neither `cryptography` nor OpenSSL `libcrypto` is available.
- **Zero plaintext credentials on disk during browser runs:** Ephemeral `blood-browser serve --cdp --shared` binds strictly `127.0.0.1`, sets a per-session 256-bit `BLOOD_BROWSER_TOKEN` via subprocess environment only, and never passes `--user-data-dir` (preventing plaintext `blood-storage.json`).
- **Cache isolation:** `fetch --auth-profile <NAME>` unconditionally enforces `no_cache=True` and never reads from or writes to `DiskCache`.
- **Origin-pinned secret grants:** `profile login` accepts `--secret` grants from environment variables or Secret Service (`secret-tool`) only, never plaintext passwords in files or CLI args, and verifies live `location.origin == grant.origin` over CDP immediately before every fill.
- **Fail-closed plaintext export:** `profile export` refuses without `--allow-plaintext-export` (and `--allow-plaintext-stdout` for `-`), and writes exported files atomically with `0o600` permissions.

## Known Threat-Model Limits

- **Static preflight only:** URL/hostname checks occur before Blood Browser connects. They cannot stop server-side HTTP 302 redirects from a public domain to an internal IP, nor DNS rebinding between preflight and fetch (even with `--resolve-dns`). Use host/container egress firewalls as your network-layer backstop.
- **Private-IP egress proxies in `serve --cdp`:** Upstream Blood Browser `0.1.12` ignores `https_proxy` env vars (requiring `--proxy-server=URL` on subprocess argv; proxy credentials are redacted from all `blood-browser-guard` logs/receipts/errors) and blocks private-IP `--proxy-server` hosts when `BLOOD_BROWSER_TOKEN` is set unless `--allow-private-networks` is passed (`--allow-private-proxy` opts in explicitly while keeping URL/cookie/origin gates strict).
- **Explicit overrides (`--allow-private`, `--allow-private-proxy`, `--allow-unsafe`):** Overrides are logged in every JSON receipt, but do not make Blood Browser safe for credentials or private services.

## Reporting a Vulnerability

This workspace is local and pre-release. Before public release, add a private vulnerability reporting contact or enable GitHub Security Advisories on the published repository. Do not open public issues containing live credentials or exploit chains against third-party sites.
