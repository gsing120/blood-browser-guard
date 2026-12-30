# Contract: Persistent Login Profile Secrets & Session Isolation

## Scope
`blood_browser_guard.profile_models`, `blood_browser_guard.profile_crypto`, `blood_browser_guard.profile_store`, `blood_browser_guard.profile_io`, `blood_browser_guard.cdp_client`, `blood_browser_guard.profile_session`, `blood_browser_guard.secret_grants`, `blood_browser_guard.login_helper`, `blood_browser_guard.profile_health`, and authenticated `blood_browser_guard.runner.fetch_urls`.

## Effects
- effects: fs (atomic `0o600` encrypted profile reads/writes and explicit `0o600` plaintext exports), process (ephemeral loopback `blood-browser serve --cdp` and optional `secret-tool` Secret Service lookup), network (authenticated CDP browser navigation and live session probes after safety-gate preflight).

## Requires
- Every profile name MUST pass `validate_profile_name` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, no path separators, no `..`, no symlinks).
- Master encryption keys MUST come from Secret Service, an environment variable, or an interactive TTY prompt — NEVER from CLI value arguments.
- Every `--secret` login grant MUST bind an explicit `scheme://host[:port]` origin and resolve strictly from environment variables or Secret Service (never plaintext in recipe files, CLI args, or prompts).
- Every target URL for capture, login, health probe, or authenticated fetch MUST pass `blood_browser_guard.gate` preflight before launching Blood Browser.
- Plaintext profile export (`profile export`) requires explicit `--allow-plaintext-export` (and `--allow-plaintext-stdout` when exporting to stdout).

## Ensures
- Profile files on disk are encrypted at rest with authenticated encryption (`AES-256-GCM` + `scrypt` KDF, unique random salt and nonce per write, profile-bound AAD), stored outside the repository by default under a `0o700` directory with atomic `0o600` file permissions, and contain zero plaintext cookie values, storage values, or origin domains. All AEAD authentication tags and secret/token comparisons execute in constant-time (`EVP_DecryptFinal_ex` / `hmac.compare_digest`) without branching on secret bytes.
- Ephemeral CDP sessions bind strictly to `127.0.0.1`, enforce a per-session random `BLOOD_BROWSER_TOKEN` passed via subprocess environment only, NEVER pass `--user-data-dir`, and leave zero plaintext cookie jars or `blood-storage.json` files on disk.
- Authenticated fetches (`--auth-profile`) unconditionally enforce `no_cache=True` and NEVER read from or write to the shared unencrypted `DiskCache`.
- Secret-grant login helpers verify via constant-time comparison (`hmac.compare_digest`) that the live page `location.origin` matches the granted origin over CDP immediately before every secret fill and abort closed on mismatch without typing the secret or saving a profile.
- Cookie values, `localStorage`/`sessionStorage` values, secret grant values, master keys, `BLOOD_BROWSER_TOKEN`, and proxy credentials NEVER appear in logs, receipts, `profile inspect` output, `profile check` reports, or error messages.
- Every profile CLI output and JSON response prominently carries the pre-alpha TLS-unaudited warning advising throwaway/low-value accounts only.

## Failure modes
- Missing AEAD crypto backend (`cryptography` and OpenSSL `libcrypto` both unavailable) fails closed with `CryptoBackendUnavailableError` rather than downgrading to plaintext.
- Tampered ciphertext, mismatched AAD/profile name, wrong passphrase (rejected via constant-time AEAD tag check), loose file permissions (any group or world permission bit set), or symlinked profile paths fail closed with `ProfileDecryptError` or `PermissionError`.
- Origin mismatch during secret-grant login raises `OriginGrantViolation`, aborts immediately, and writes no profile.
- Failed login verification (`--wait-selector` timeout) or failed session health probe exits non-zero (`1` or `2`) with explicit structured reason — never silent success.

## Assumptions
- Blood Browser `0.1.12` is pre-alpha software with an unaudited TLS implementation; persistent login profiles carry session credentials and are intended strictly for synthetic tests and throwaway/low-value accounts until upstream completes a TLS security audit.
- Local POSIX filesystem permissions (`0o700`/`0o600`) and atomic `os.replace` are enforced by the host OS.
