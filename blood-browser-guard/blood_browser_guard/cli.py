"""Unified `blood-browser-guard` CLI with built-in safety gate and companion door dispatch."""

from __future__ import annotations

import argparse
import importlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from blood_browser_guard import __version__
from blood_browser_guard.cache import DiskCache
from blood_browser_guard.compat_matrix import format_compat_markdown, run_compat_matrix
from blood_browser_guard.config import (
    ALL_OUTPUTS,
    VALID_PROFILES,
    default_cache_dir,
    default_profile_dir,
    resolve_binary,
    resolve_proxy,
    resolve_wrapper,
    sanitize_proxy_for_display,
)
from blood_browser_guard.gate import evaluate_url, scan_targets
from blood_browser_guard.login_helper import (
    LoginRecipe,
    LoginStep,
    load_login_recipe,
    run_secret_grant_login,
)
from blood_browser_guard.pool import ServePool
from blood_browser_guard.profile_crypto import (
    DEFAULT_KEY_ENV,
    detect_crypto_backend,
    resolve_master_key,
)
from blood_browser_guard.profile_health import check_profile_health
from blood_browser_guard.profile_io import (
    VALID_IO_FORMATS,
    export_blood_cookie_jar,
    export_netscape_cookies,
    export_playwright_storage_state,
    import_blood_cookie_jar,
    import_netscape_cookies,
    import_playwright_storage_state,
    merge_profiles,
    write_plaintext_export_file,
)
from blood_browser_guard.profile_models import TLS_UNAUDITED_WARNING, redact_secret_values
from blood_browser_guard.profile_session import capture_profile_state
from blood_browser_guard.profile_store import ProfileStore
from blood_browser_guard.runner import fetch_urls
from blood_browser_guard.secret_grants import parse_secret_grant, secret_service_available

SIBLING_DOORS: dict[str, tuple[str, str]] = {
    "benchmark": ("blood_browser_benchmark.cli", "blood-browser-benchmark"),
    "bench": ("blood_browser_benchmark.cli", "blood-browser-benchmark"),
    "diff": ("blood_page_diff.cli", "blood-page-diff"),
    "watch": ("blood_page_diff.cli", "blood-page-diff"),
    "extract": ("blood_browser_extract.cli", "blood-browser-extract"),
}


def _try_dispatch_sibling(door: str, argv: list[str]) -> int:
    module_name, folder_name = SIBLING_DOORS[door]
    try:
        mod = importlib.import_module(module_name)
        return int(mod.main(argv))
    except ImportError:
        sibling_root = Path(__file__).resolve().parents[2] / folder_name
        if sibling_root.is_dir() and str(sibling_root) not in sys.path:
            sys.path.insert(0, str(sibling_root))
            try:
                mod = importlib.import_module(module_name)
                return int(mod.main(argv))
            except ImportError:
                pass
    print(
        f"blood-browser-guard {door}: companion package '{folder_name}' is not installed or not found at ../{folder_name}.",
        file=sys.stderr,
    )
    return 2


def _parse_viewport(raw: str | None) -> tuple[int, int] | None:
    if not raw:
        return None
    parts = raw.lower().split("x", 1)
    if len(parts) != 2:
        raise ValueError(f"Invalid viewport {raw!r}; expected WIDTHxHEIGHT (e.g. 1280x720).")
    return int(parts[0]), int(parts[1])


def _is_url_like(value: str) -> bool:
    v = value.strip()
    return "://" in v or v.startswith(("file:", "data:", "javascript:", "ftp:", "mailto:"))


def _cmd_fetch(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="blood-browser-guard fetch",
        description="Fetch one or more public URLs via Blood Browser with safety gate, caching, and receipts.",
    )
    p.add_argument("urls", nargs="+", help="One or more public HTTP(S) URLs to fetch")
    p.add_argument(
        "--outputs",
        default="markdown",
        help=f"Comma-separated outputs ({','.join(ALL_OUTPUTS)}). Default: markdown",
    )
    p.add_argument("--profile", choices=VALID_PROFILES, default="auto", help="Adaptive/explicit fetch profile.")
    p.add_argument("--backend", choices=("auto", "serve", "cli"), default="auto", help="Execution backend.")
    p.add_argument("--cache-dir", default=None, help="Override disk cache directory.")
    p.add_argument("--ttl", type=float, default=3600.0, help="Cache TTL in seconds (default 3600).")
    p.add_argument("--no-cache", action="store_true", help="Bypass cache read and write.")
    p.add_argument("--refresh", action="store_true", help="Force fresh fetch and overwrite cache entry.")
    p.add_argument("-j", "--concurrency", type=int, default=4, help="Max concurrent misses (1..16).")
    p.add_argument("--retries", type=int, default=2, help="Max transient retries (default 2).")
    p.add_argument("--viewport", default=None, help="Viewport WIDTHxHEIGHT (e.g. 1280x720).")
    p.add_argument("--main-only", action="store_true", help="Extract main content only.")
    p.add_argument("--selector", default=None, help="CSS selector to scope output.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit full JSON envelope with timing receipts.")
    p.add_argument("--receipt", default=None, help="Write JSON timing receipt to FILE.")
    p.add_argument("--allow-private", action="store_true", help="Explicitly allow private/loopback targets (logged).")
    p.add_argument(
        "--allow-private-proxy",
        action="store_true",
        help="Explicitly allow Blood Browser CDP to connect via a private-IP egress proxy while keeping URL gate strict.",
    )
    p.add_argument("--allow-unsafe", action="store_true", help="Explicitly allow unsafe schemes/secrets (logged).")
    p.add_argument("--auth-profile", default=None, help="Named encrypted login profile (forces no_cache=True).")
    p.add_argument("--profile-dir", default=None, help="Override encrypted profile directory.")
    p.add_argument(
        "--key-source",
        choices=("auto", "secret-service", "env", "prompt"),
        default="auto",
        help="Master key source for --auth-profile (never pass keys as CLI values).",
    )
    p.add_argument("--key-env", default=DEFAULT_KEY_ENV, help=f"Env var for master key (default {DEFAULT_KEY_ENV}).")
    args = p.parse_args(argv)

    try:
        vp = _parse_viewport(args.viewport)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.auth_profile and not args.as_json:
        print(TLS_UNAUDITED_WARNING, file=sys.stderr)

    try:
        res = fetch_urls(
            args.urls,
            outputs=args.outputs,
            profile=args.profile,
            backend=args.backend,
            cache_dir=args.cache_dir,
            ttl_seconds=args.ttl,
            no_cache=args.no_cache,
            refresh=args.refresh,
            concurrency=args.concurrency,
            retries=args.retries,
            viewport=vp,
            main_only=args.main_only,
            selector=args.selector,
            allow_private=args.allow_private,
            allow_private_proxy=args.allow_private_proxy,
            allow_unsafe=args.allow_unsafe,
            auth_profile=args.auth_profile,
            profile_dir=args.profile_dir,
            key_source=args.key_source,
            key_env=args.key_env,
        )
    except Exception as exc:
        safe_err = redact_secret_values(str(exc))
        if args.as_json:
            print(json.dumps({"ok": False, "error": safe_err, "tls_warning": TLS_UNAUDITED_WARNING}, indent=2))
        else:
            print(f"error: {safe_err}", file=sys.stderr)
        return 1

    if args.receipt:
        receipt_path = Path(args.receipt)
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_payload: dict[str, Any] = {
            "ok": res.get("ok"),
            "gate": res.get("gate"),
            "summary": res.get("summary"),
            "receipts": [r.get("receipt") for r in res.get("results", [])],
        }
        if args.auth_profile:
            receipt_payload["auth_profile"] = res.get("auth_profile")
            receipt_payload["no_cache_enforced"] = res.get("no_cache_enforced")
            receipt_payload["tls_warning"] = res.get("tls_warning")
        receipt_path.write_text(json.dumps(receipt_payload, indent=2), encoding="utf-8")

    if args.as_json or res.get("gate_blocked"):
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return int(res.get("exit_code", 0))

    for item in res.get("results", []):
        if not item.get("ok"):
            print(f"[ERROR] {item.get('url')}: {item.get('error')}", file=sys.stderr)
            continue
        data = item.get("data") or {}
        if len(data) == 1 and "markdown" in data:
            print(data["markdown"])
        elif len(data) == 1 and "text" in data:
            print(data["text"])
        elif len(data) == 1 and "html" in data:
            print(data["html"])
        else:
            print(json.dumps(data, indent=2, ensure_ascii=False))

    return int(res.get("exit_code", 0))


def _cmd_cache(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="blood-browser-guard cache",
        description="Inspect or manage the content-addressed disk cache.",
    )
    p.add_argument("action", choices=("stats", "list", "prune", "clear"))
    p.add_argument("--cache-dir", default=None, help="Override disk cache directory.")
    p.add_argument("--max-age", type=float, default=86400.0, help="Max age in seconds for prune (default 86400).")
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)

    cache = DiskCache(args.cache_dir or default_cache_dir())
    if args.action == "stats":
        out: Any = cache.stats()
    elif args.action == "list":
        out = cache.list_entries()
    elif args.action == "prune":
        out = cache.prune(max_age_seconds=args.max_age)
    else:
        out = cache.clear()

    if args.as_json:
        print(json.dumps(out, indent=2))
    else:
        if isinstance(out, list):
            for entry in out:
                print(
                    f"{entry['key'][:12]}  {entry['age_seconds']:>8.1f}s  "
                    f"{entry['size_bytes']:>8}B  {entry['profile']:<8}  {entry['url']}"
                )
        else:
            for k, v in out.items():
                print(f"{k}: {v}")
    return 0


def _cmd_pool(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="blood-browser-guard pool",
        description="Manage persistent warm `blood-browser serve` pool.",
    )
    p.add_argument("action", choices=("start", "stop", "status"))
    p.add_argument("--port", type=int, default=0, help="Loopback port (0 = auto free port).")
    p.add_argument("--workers", "-j", type=int, default=4, help="Resident worker count (1..16).")
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)

    try:
        if args.action == "start":
            out = ServePool.start_daemon(port=args.port, workers=args.workers)
        elif args.action == "stop":
            out = ServePool.stop_daemon()
        else:
            out = ServePool.daemon_status()
    except Exception as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(out, indent=2))
    else:
        for k, v in out.items():
            print(f"{k}: {v}")
    return 0


def _cmd_gate(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="blood-browser-guard gate",
        description="Static safety gate for Blood Browser URLs, eval scripts, agent tasks, headers, and CLI flags.",
    )
    p.add_argument("targets", nargs="*", help="URLs, local script files, or directories to scan.")
    p.add_argument("--urls-from", default=None, help="Read newline-separated URLs from FILE ('#' comments ignored).")
    p.add_argument("--script", action="append", default=[], help="Local JS/eval/agent script file or directory to scan.")
    p.add_argument("--header", action="append", default=[], help="HTTP header ('Name: Value') to audit.")
    p.add_argument(
        "--cmd-args",
        nargs=argparse.REMAINDER,
        default=None,
        help="Blood Browser CLI arguments to audit (consumes remaining args).",
    )
    p.add_argument("--fail-under", type=int, default=80, help="Exit 1 if score < N (default 80).")
    p.add_argument("--allow-private", action="store_true", help="Allow loopback/RFC1918/metadata targets.")
    p.add_argument("--allow-unsafe", action="store_true", help="Allow unsafe schemes, secrets, and script patterns.")
    p.add_argument("--resolve-dns", action="store_true", help="Resolve hostnames to check for private IP answers.")
    p.add_argument(
        "--with-skill-scan",
        action="store_true",
        help="If `skill-scan` is installed, run it on scanned local paths and merge findings.",
    )
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report.")
    args = p.parse_args(argv)

    urls: list[str] = []
    paths: list[Path] = []

    for t in args.targets:
        tp = Path(t)
        if not _is_url_like(t) and tp.exists():
            paths.append(tp)
        else:
            urls.append(t)

    if args.urls_from:
        up = Path(args.urls_from)
        if not up.is_file():
            print(f"blood-browser-guard gate: URLs file not found: {args.urls_from}", file=sys.stderr)
            return 2
        for line in up.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                urls.append(s)

    for sp_raw in args.script:
        sp = Path(sp_raw)
        if not sp.exists():
            print(f"blood-browser-guard gate: script path not found: {sp_raw}", file=sys.stderr)
            return 2
        paths.append(sp)

    if not urls and not paths and not args.header and not args.cmd_args:
        p.print_help(sys.stderr)
        return 2

    report = scan_targets(
        urls=urls,
        paths=paths,
        headers=args.header,
        cmd_args=args.cmd_args,
        allow_private=args.allow_private,
        allow_unsafe=args.allow_unsafe,
        resolve_dns=args.resolve_dns,
        with_skill_scan=args.with_skill_scan,
        fail_under=args.fail_under,
    )

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        status = "PASS" if report["passed"] else "BLOCKED"
        print(
            f"blood-browser-guard gate: {report['score']}/100 ({report['verdict']}) — {status} "
            f"[urls={report['urls_scanned']}, files={report['files_scanned']}, findings={len(report['findings'])}]"
        )
        if args.with_skill_scan:
            print(f"  skill-scan adapter: {report['skill_scan_adapter']}")
        for f in report["findings"]:
            print(
                f"  [{f['severity'].upper()}] {f['rule']} ({f['target']}:{f['line']}): "
                f"{f['message']} | {f['evidence']}"
            )
    return 0 if report["passed"] else 1


def _cmd_doctor(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="blood-browser-guard doctor",
        description="Check Blood Browser binary, proxy hygiene, serve readiness, cache, and safety gate.",
    )
    p.add_argument("--json", action="store_true", dest="as_json")
    args = p.parse_args(argv)

    bin_path = resolve_binary()
    wrapper_path = resolve_wrapper()
    proxy, no_proxy = resolve_proxy()
    version_str = None
    if bin_path is not None:
        try:
            proc = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                version_str = proc.stdout.strip()
        except Exception:
            pass

    serve_ok = False
    serve_error = None
    if bin_path is not None:
        try:
            with ServePool(binary=bin_path, workers=1) as pool:
                serve_ok = bool(pool.port > 0)
        except Exception as exc:
            serve_error = str(exc)

    cache_dir = default_cache_dir()
    cache_writable = False
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        probe = cache_dir / ".doctor_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        cache_writable = True
    except OSError:
        cache_writable = False

    gate_priv = evaluate_url("http://127.0.0.1:9222/")
    gate_file = evaluate_url("file:///etc/hosts")
    gate_pub = evaluate_url("https://example.com/")
    gate_ok = (
        gate_priv["verdict"] != "clean"
        and gate_file["verdict"] != "clean"
        and gate_pub["verdict"] == "clean"
    )

    report = {
        "blood_browser_guard_version": __version__,
        "binary": str(bin_path) if bin_path else None,
        "binary_version": version_str,
        "wrapper": str(wrapper_path) if wrapper_path else None,
        "proxy_configured": bool(proxy),
        "proxy_safe": sanitize_proxy_for_display(proxy),
        "no_proxy_count": len(no_proxy),
        "serve_ready": serve_ok,
        "serve_error": serve_error,
        "pool_daemon": ServePool.daemon_status(),
        "cache_dir": str(cache_dir),
        "cache_writable": cache_writable,
        "gate_self_test": gate_ok,
        "profile_crypto_backend": detect_crypto_backend(),
        "secret_service_available": secret_service_available(),
        "profile_dir": str(default_profile_dir()),
        "ok": bool(bin_path and serve_ok and cache_writable and gate_ok),
    }

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        for k, v in report.items():
            print(f"{k}: {v}")
    return 0 if report["ok"] else 1


def _add_profile_common_args(p: argparse.ArgumentParser, *, include_key: bool = True) -> None:
    p.add_argument("--profile-dir", default=None, help="Override encrypted profile directory.")
    if include_key:
        p.add_argument(
            "--key-source",
            choices=("auto", "secret-service", "env", "prompt"),
            default="auto",
            help="Master key source (never pass keys as CLI values).",
        )
        p.add_argument("--key-env", default=DEFAULT_KEY_ENV, help=f"Env var for master key (default {DEFAULT_KEY_ENV}).")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output.")


def _cmd_profile(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(
            "blood-browser-guard profile — Manage encrypted persistent login profiles (0600)\n\n"
            f"{TLS_UNAUDITED_WARNING}\n\n"
            "Subcommands:\n"
            "  list        List encrypted profiles without decrypting\n"
            "  inspect     Decrypt and show redacted summary (origins, counts, expiry — zero secrets)\n"
            "  delete      Delete an encrypted profile file\n"
            "  rotate-key  Re-encrypt a profile with a new master key, salt, and nonce\n"
            "  import      Import Playwright storageState, Netscape cookies, or Blood cookie-jar\n"
            "  export      Export profile (fails closed without --allow-plaintext-export)\n"
            "  capture     Capture multi-origin cookies + localStorage + sessionStorage via CDP\n"
            "  login       Scripted login via origin-pinned --secret grants + wait-for-selector\n"
            "  check       Session health check (per-origin cookie expiry + live CDP probe)\n"
            "  matrix      Run synthetic/public compatibility matrix (no real accounts)\n"
        )
        return 0

    sub, rest = argv[0], argv[1:]
    try:
        if sub == "list":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile list")
            _add_profile_common_args(p, include_key=False)
            args = p.parse_args(rest)
            store = ProfileStore(args.profile_dir)
            items = store.list_profiles()
            out = {"profiles": items, "profile_dir": str(store.profile_dir), "tls_warning": TLS_UNAUDITED_WARNING}
            if args.as_json:
                print(json.dumps(out, indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                if not items:
                    print("No profiles stored.")
                for it in items:
                    print(f"{it['name']:<24}  {it['mode_octal']:<7}  {it['size_bytes']:>8}B  perms_ok={it['perms_ok']}")
            return 0

        if sub == "inspect":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile inspect")
            p.add_argument("name", help="Profile name")
            _add_profile_common_args(p)
            args = p.parse_args(rest)
            key = resolve_master_key(key_source=args.key_source, key_env=args.key_env)
            meta = ProfileStore(args.profile_dir).inspect_metadata(args.name, key)
            if args.as_json:
                print(json.dumps(meta, indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                print(f"profile: {meta['name']}")
                print(f"origins: {', '.join(meta['origins']) or '(none)'}")
                print(
                    f"cookies: {meta['cookie_count']} "
                    f"(session={meta['cookie_session_only_count']}, expired={meta['cookie_expired_count']})"
                )
                print(f"probes:  {meta['probe_count']}")
            return 0

        if sub == "delete":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile delete")
            p.add_argument("name", help="Profile name")
            p.add_argument("--yes", action="store_true", help="Confirm deletion.")
            _add_profile_common_args(p, include_key=False)
            args = p.parse_args(rest)
            res = ProfileStore(args.profile_dir).delete(args.name)
            res["tls_warning"] = TLS_UNAUDITED_WARNING
            if args.as_json:
                print(json.dumps(res, indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                print(f"Deleted profile {res['name']!r}")
            return 0

        if sub == "rotate-key":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile rotate-key")
            p.add_argument("name", help="Profile name")
            p.add_argument("--old-key-env", default=DEFAULT_KEY_ENV, help="Env var holding current master key.")
            p.add_argument("--new-key-env", required=True, help="Env var holding new master key.")
            p.add_argument("--profile-dir", default=None)
            p.add_argument("--key-source", choices=("auto", "secret-service", "env", "prompt"), default="env")
            p.add_argument("--json", action="store_true", dest="as_json")
            args = p.parse_args(rest)
            old_key = resolve_master_key(key_source=args.key_source, key_env=args.old_key_env)
            new_key = resolve_master_key(key_source="env", key_env=args.new_key_env)
            saved = ProfileStore(args.profile_dir).rotate_key(args.name, old_key, new_key)
            out = {"rotated": True, "name": args.name, "path": str(saved), "tls_warning": TLS_UNAUDITED_WARNING}
            if args.as_json:
                print(json.dumps(out, indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                print(f"Rotated master key for profile {args.name!r}")
            return 0

        if sub == "import":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile import")
            p.add_argument("name", help="Target profile name")
            p.add_argument("--from", dest="src_file", required=True, help="Source cookie/storageState file")
            p.add_argument("--format", dest="fmt", choices=VALID_IO_FORMATS, required=True)
            p.add_argument("--merge", action="store_true", help="Merge into existing encrypted profile if present.")
            p.add_argument("--shred-source", action="store_true", help="Unlink plaintext source file after encrypted save.")
            _add_profile_common_args(p)
            args = p.parse_args(rest)

            src_path = Path(args.src_file).expanduser()
            if args.fmt == "playwright":
                incoming, warnings = import_playwright_storage_state(src_path, args.name)
            elif args.fmt == "netscape":
                incoming, warnings = import_netscape_cookies(src_path, args.name)
            else:
                incoming, warnings = import_blood_cookie_jar(src_path, args.name)

            key = resolve_master_key(key_source=args.key_source, key_env=args.key_env)
            store = ProfileStore(args.profile_dir)
            final_prof = incoming
            if args.merge and store.profile_path(args.name).exists():
                existing = store.load(args.name, key)
                final_prof = merge_profiles(existing, incoming)
            saved = store.save(final_prof, key)
            shredded = False
            if args.shred_source:
                src_path.unlink(missing_ok=True)
                shredded = True
            out = {
                "imported": True,
                "name": final_prof.name,
                "format": args.fmt,
                "cookie_count": len(final_prof.cookies),
                "origin_count": len(final_prof.origins),
                "path": str(saved),
                "source_shredded": shredded,
                "warnings": warnings,
                "tls_warning": TLS_UNAUDITED_WARNING,
            }
            if args.as_json:
                print(json.dumps(out, indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                print(f"Imported {args.fmt} into encrypted profile {final_prof.name!r} (cookies={len(final_prof.cookies)}, origins={len(final_prof.origins)})")
                for w in warnings:
                    print(f"  warning: {w}", file=sys.stderr)
            return 0

        if sub == "export":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile export")
            p.add_argument("name", help="Profile name")
            p.add_argument("--to", dest="dest_file", required=True, help="Output file path (or '-' with --allow-plaintext-stdout)")
            p.add_argument("--format", dest="fmt", choices=VALID_IO_FORMATS, required=True)
            p.add_argument("--include-session-storage", action="store_true", help="Include sessionStorage in Playwright export.")
            p.add_argument("--allow-plaintext-export", action="store_true", help="Required opt-in to write decrypted credentials.")
            p.add_argument("--allow-plaintext-stdout", action="store_true", help="Required opt-in when --to -.")
            _add_profile_common_args(p)
            args = p.parse_args(rest)

            key = resolve_master_key(key_source=args.key_source, key_env=args.key_env)
            prof = ProfileStore(args.profile_dir).load(args.name, key)
            if args.fmt == "playwright":
                data_obj, warnings = export_playwright_storage_state(
                    prof, include_session_storage=args.include_session_storage
                )
                content = json.dumps(data_obj, indent=2) + "\n"
            elif args.fmt == "netscape":
                content, warnings = export_netscape_cookies(prof)
            else:
                jar_obj, warnings = export_blood_cookie_jar(prof)
                content = json.dumps(jar_obj, indent=2) + "\n"

            write_res = write_plaintext_export_file(
                args.dest_file,
                content,
                allow_plaintext_export=args.allow_plaintext_export,
                allow_plaintext_stdout=args.allow_plaintext_stdout,
            )
            out = {
                **write_res,
                "name": prof.name,
                "format": args.fmt,
                "warnings": warnings,
                "tls_warning": TLS_UNAUDITED_WARNING,
            }
            if args.dest_file != "-":
                if args.as_json:
                    print(json.dumps(out, indent=2))
                else:
                    print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                    print(f"Exported profile {prof.name!r} to {write_res['target']} ({write_res['mode_octal']})")
                    for w in warnings:
                        print(f"  warning: {w}", file=sys.stderr)
            return 0

        if sub == "capture":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile capture")
            p.add_argument("name", help="Profile name")
            p.add_argument("--url", required=True, help="URL to open and capture session state from")
            p.add_argument("--extra-origin", action="append", default=[], help="Additional origin to snapshot DOMStorage for")
            p.add_argument("--wait-selector", default=None, help="CSS selector to wait for before capture")
            p.add_argument("--settle-ms", type=int, default=400)
            p.add_argument("--timeout-ms", type=int, default=15000)
            p.add_argument("--merge", action="store_true", help="Restore and merge into existing profile")
            p.add_argument("--allow-private", action="store_true")
            p.add_argument("--allow-private-proxy", action="store_true")
            p.add_argument("--allow-unsafe", action="store_true")
            _add_profile_common_args(p)
            args = p.parse_args(rest)

            key = resolve_master_key(key_source=args.key_source, key_env=args.key_env)
            store = ProfileStore(args.profile_dir)
            existing = store.load(args.name, key) if (args.merge and store.profile_path(args.name).exists()) else None
            prof, receipt = capture_profile_state(
                args.url,
                args.name,
                extra_origins=tuple(args.extra_origin),
                wait_selector=args.wait_selector,
                settle_ms=args.settle_ms,
                timeout_ms=args.timeout_ms,
                existing_profile=existing,
                allow_private=args.allow_private,
                allow_private_proxy=args.allow_private_proxy,
                allow_unsafe=args.allow_unsafe,
            )
            saved = store.save(prof, key)
            receipt["path"] = str(saved)
            if args.as_json:
                print(json.dumps(receipt, indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                print(f"Captured encrypted profile {prof.name!r} (cookies={receipt['cookie_count']}, origins={receipt['origin_count']})")
            return 0

        if sub == "login":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile login")
            p.add_argument("name", help="Profile name")
            p.add_argument("--recipe", default=None, help="JSON login recipe file (must contain zero plaintext secrets)")
            p.add_argument("--url", default=None, help="Login URL (when not using --recipe)")
            p.add_argument("--secret", action="append", default=[], help="Origin-pinned secret grant: NAME=https://origin")
            p.add_argument("--fill-secret", action="append", default=[], help="Step 'SELECTOR=GRANT_NAME' (when not using --recipe)")
            p.add_argument("--submit-selector", default=None, help="Button/form selector to click/submit")
            p.add_argument("--wait-selector", default=None, help="Required logged-in CSS selector")
            p.add_argument("--wait-not-selector", default=None)
            p.add_argument("--wait-url-prefix", default=None)
            p.add_argument("--probe-url", default=None)
            p.add_argument("--timeout-ms", type=int, default=15000)
            p.add_argument("--allow-private", action="store_true")
            p.add_argument("--allow-private-proxy", action="store_true")
            p.add_argument("--allow-unsafe", action="store_true")
            _add_profile_common_args(p)
            args = p.parse_args(rest)

            grants = {}
            for spec in args.secret:
                g = parse_secret_grant(spec)
                grants[g.name] = g

            if args.recipe:
                recipe = load_login_recipe(
                    args.recipe, allow_private=args.allow_private, allow_unsafe=args.allow_unsafe
                )
            else:
                if not args.url or not args.wait_selector:
                    raise ValueError("Either --recipe or both --url and --wait-selector are required.")
                steps: list[LoginStep] = []
                for item in args.fill_secret:
                    if "=" not in item:
                        raise ValueError(f"Invalid --fill-secret {item!r}; expected SELECTOR=GRANT_NAME.")
                    sel, gname = item.rsplit("=", 1)
                    steps.append(LoginStep(action="fill_secret", selector=sel.strip(), secret=gname.strip()))
                if args.submit_selector:
                    steps.append(LoginStep(action="click", selector=args.submit_selector))
                else:
                    steps.append(LoginStep(action="submit"))
                recipe = LoginRecipe(
                    login_url=args.url,
                    steps=tuple(steps),
                    wait_selector=args.wait_selector,
                    wait_not_selector=args.wait_not_selector,
                    wait_url_prefix=args.wait_url_prefix,
                    probe_url=args.probe_url,
                    timeout_ms=args.timeout_ms,
                )

            key = resolve_master_key(key_source=args.key_source, key_env=args.key_env)
            prof, receipt = run_secret_grant_login(
                recipe,
                grants,
                args.name,
                allow_private=args.allow_private,
                allow_private_proxy=args.allow_private_proxy,
                allow_unsafe=args.allow_unsafe,
            )
            saved = ProfileStore(args.profile_dir).save(prof, key)
            receipt["path"] = str(saved)
            if args.as_json:
                print(json.dumps(receipt, indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                print(f"Login verified & saved encrypted profile {prof.name!r} (cookies={receipt['cookie_count']}, origins={receipt['origin_count']})")
            return 0

        if sub == "check":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile check")
            p.add_argument("name", help="Profile name")
            p.add_argument("--probe-url", default=None)
            p.add_argument("--logged-in-selector", default=None)
            p.add_argument("--logged-out-selector", default=None)
            p.add_argument("--expected-url-prefix", default=None)
            p.add_argument("--expiring-within-seconds", type=float, default=3600.0)
            p.add_argument("--offline", action="store_true")
            p.add_argument("--strict", action="store_true")
            p.add_argument("--timeout-ms", type=int, default=15000)
            p.add_argument("--allow-private", action="store_true")
            p.add_argument("--allow-private-proxy", action="store_true")
            p.add_argument("--allow-unsafe", action="store_true")
            _add_profile_common_args(p)
            args = p.parse_args(rest)

            key = resolve_master_key(key_source=args.key_source, key_env=args.key_env)
            prof = ProfileStore(args.profile_dir).load(args.name, key)
            report = check_profile_health(
                prof,
                probe_url=args.probe_url,
                logged_in_selector=args.logged_in_selector,
                logged_out_selector=args.logged_out_selector,
                expected_url_prefix=args.expected_url_prefix,
                expiring_within_seconds=args.expiring_within_seconds,
                offline=args.offline,
                strict=args.strict,
                allow_private=args.allow_private,
                allow_private_proxy=args.allow_private_proxy,
                allow_unsafe=args.allow_unsafe,
                timeout_ms=args.timeout_ms,
            )
            if args.as_json:
                print(json.dumps(report.to_dict(), indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                print(f"profile: {report.profile}  status={report.status}  relogin_needed={report.relogin_needed}")
                for w in report.warnings:
                    print(f"  warning: {w}", file=sys.stderr)
            return int(report.exit_code)

        if sub == "matrix":
            p = argparse.ArgumentParser(prog="blood-browser-guard profile matrix")
            p.add_argument("--synthetic-only", action="store_true")
            p.add_argument("--public-only", action="store_true")
            p.add_argument("--output", default=None)
            p.add_argument("--json", action="store_true", dest="as_json")
            args = p.parse_args(rest)
            report = run_compat_matrix(
                include_synthetic=not args.public_only,
                include_public=not args.synthetic_only,
            )
            if args.output:
                op = Path(args.output)
                op.parent.mkdir(parents=True, exist_ok=True)
                op.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            if args.as_json:
                print(json.dumps(report, indent=2))
            else:
                print(TLS_UNAUDITED_WARNING, file=sys.stderr)
                print(format_compat_markdown(report))
            counts = (report.get("summary") or {}).get("counts") or {}
            return 0 if int(counts.get("FAIL", 0)) == 0 else 1

        print(f"Unknown profile subcommand: {sub!r}", file=sys.stderr)
        return 2
    except Exception as exc:
        safe_err = redact_secret_values(str(exc))
        if "--json" in rest:
            print(json.dumps({"ok": False, "error": safe_err, "tls_warning": TLS_UNAUDITED_WARNING}, indent=2))
        else:
            print(f"error: {safe_err}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(
            "blood-browser-guard ("
            + __version__
            + ") — Blood Browser, safe and cached by default\n\n"
            "Core commands:\n"
            "  fetch      Fetch public URLs with gate, dedupe, cache, pool, retry, adaptive profiles\n"
            "  profile    Manage encrypted persistent login profiles (list|inspect|import|export|capture|login|check|matrix)\n"
            "  gate       Static safety gate for URLs, scripts/dirs, headers, and CLI args\n"
            "  cache      Inspect or prune the content-addressed disk cache (stats|list|prune|clear)\n"
            "  pool       Manage persistent warm `serve` pool (start|stop|status)\n"
            "  doctor     Verify binary, proxy hygiene, serve readiness, cache, crypto, and safety gate\n\n"
            "Companion tool commands (when installed/present):\n"
            "  benchmark  Repeatable cold/warm/profile/cached p50/p95 benchmark harness (alias: bench)\n"
            "  diff       Snapshot, SHA-256 provenance, diff, and alert on page changes (alias: watch)\n"
            "  extract    Preset & schema-validated extraction over cached HTML\n"
        )
        return 0

    if args[0] in ("-V", "--version"):
        print(f"blood-browser-guard {__version__}")
        return 0

    cmd, rest = args[0], args[1:]
    if cmd == "fetch":
        return _cmd_fetch(rest)
    if cmd == "profile":
        return _cmd_profile(rest)
    if cmd == "gate":
        return _cmd_gate(rest)
    if cmd == "cache":
        return _cmd_cache(rest)
    if cmd == "pool":
        return _cmd_pool(rest)
    if cmd == "doctor":
        return _cmd_doctor(rest)
    if cmd in SIBLING_DOORS:
        return _try_dispatch_sibling(cmd, rest)

    print(f"Unknown command: {cmd!r}. Run `blood-browser-guard --help` for usage.", file=sys.stderr)
    return 2
