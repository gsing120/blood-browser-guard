"""Standalone benchmark runner for raw Blood Browser CLI, warm serve, and optional blood-browser-guard."""

from __future__ import annotations

import importlib
import ipaddress
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from blood_browser_benchmark.stats import summarize_timings

DEFAULT_URLS = ("https://example.com", "https://docs.python.org/3/")
DEFAULT_BINARY_PATH = Path.home() / "workspace" / "tools" / "blood-browser" / "bin" / "blood-browser"
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _resolve_binary(override: str | None = None) -> Path | None:
    candidates: list[str] = []
    if override:
        candidates.append(override)
    env_bin = os.environ.get("BLOOD_BROWSER_BIN")
    if env_bin:
        candidates.append(env_bin)
    candidates.append(str(DEFAULT_BINARY_PATH))
    which = shutil.which("blood-browser")
    if which:
        candidates.append(which)
    for c in candidates:
        p = Path(c).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p.resolve()
    return None


def _resolve_proxy() -> tuple[str | None, list[str]]:
    proxy = (
        os.environ.get("https_proxy")
        or os.environ.get("HTTPS_PROXY")
        or os.environ.get("http_proxy")
        or os.environ.get("HTTP_PROXY")
        or ""
    ).strip()
    no_proxy_raw = (os.environ.get("no_proxy") or os.environ.get("NO_PROXY") or "").strip()
    no_proxy = [x.strip() for x in no_proxy_raw.split(",") if x.strip()]
    return (proxy or None, no_proxy)


def _try_import_guard_module(submod: str) -> Any | None:
    full = f"blood_browser_guard.{submod}"
    try:
        return importlib.import_module(full)
    except ImportError:
        sibling = Path(__file__).resolve().parents[2] / "blood-browser-guard"
        if sibling.is_dir() and (sibling / "blood_browser_guard").is_dir():
            if str(sibling) not in sys.path:
                sys.path.insert(0, str(sibling))
            try:
                return importlib.import_module(full)
            except ImportError:
                return None
    return None


def _check_urls_public(urls: list[str]) -> list[str]:
    """Fail closed on non-HTTP(S) or loopback/private targets when running standalone."""
    errors: list[str] = []
    gate_mod = _try_import_guard_module("gate")
    if gate_mod is not None:
        res = gate_mod.scan_targets(urls=urls)
        if not res["passed"]:
            for f in res["findings"]:
                errors.append(f"{f['rule']}: {f['message']}")
        return errors

    # Standalone minimal fallback check when blood-browser-guard is not installed
    for url in urls:
        parsed = urlsplit(url.strip())
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        if scheme not in ("http", "https"):
            errors.append(f"Disallowed scheme {scheme!r} for {url}")
            continue
        if parsed.username is not None or parsed.password is not None:
            errors.append(f"Embedded URL credentials blocked for {host}")
        if host in ("localhost", "ip6-localhost", "metadata.google.internal") or host.endswith((".local", ".internal")):
            errors.append(f"Private/local host blocked: {host}")
            continue
        try:
            ip = ipaddress.ip_address(host)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:
                errors.append(f"Non-public IP blocked: {ip}")
        except ValueError:
            pass
    return errors


def _run_raw_cli_command(
    binary: Path,
    subcmd: str,
    url: str,
    *,
    extra_args: list[str] | None = None,
    proxy: str | None = None,
    timeout_s: float = 35.0,
) -> dict[str, Any]:
    cmd = [str(binary), subcmd]
    if extra_args:
        cmd.extend(extra_args)
    cmd.extend(["--json", "--timings"])
    if proxy:
        cmd.extend(["--proxy", proxy])
    cmd.append(url)

    env = os.environ.copy()
    env["BLOOD_BROWSER_NO_UPDATE_NOTIFIER"] = "1"
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout_s)
        wall_ms = (time.perf_counter() - t0) * 1000.0
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "wall_ms": (time.perf_counter() - t0) * 1000.0,
            "timeout": True,
            "error": "timeout",
            "md_bytes": 0,
            "notes": [],
        }

    parsed: dict[str, Any] = {}
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            parsed = {}
    data = parsed.get("data") if isinstance(parsed.get("data"), dict) else {}
    md = data.get("markdown") if isinstance(data.get("markdown"), str) else ""
    if not md and subcmd == "markdown" and isinstance(parsed.get("data"), str):
        md = parsed["data"]
    notes = [str(n) for n in (parsed.get("notes") or [])] if isinstance(parsed.get("notes"), list) else []
    timed_out = proc.returncode == 5 or any("cutoff" in n.lower() or "gave up waiting" in n.lower() for n in notes)
    return {
        "ok": proc.returncode == 0,
        "wall_ms": wall_ms,
        "timeout": timed_out,
        "error": "" if proc.returncode == 0 else f"exit_{proc.returncode}",
        "md_bytes": len(md.encode("utf-8")),
        "notes": notes,
    }


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _StandaloneServe:
    def __init__(self, binary: Path, workers: int = 2) -> None:
        self.binary = binary
        self.workers = workers
        self.port = _find_free_port()
        self._proc: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> _StandaloneServe:
        env = os.environ.copy()
        env["BLOOD_BROWSER_NO_UPDATE_NOTIFIER"] = "1"
        self._proc = subprocess.Popen(
            [
                str(self.binary),
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--warm-workers",
                "-j",
                str(self.workers),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with _NO_PROXY_OPENER.open(f"http://127.0.0.1:{self.port}/ready", timeout=0.25) as r:
                    if r.status == 200:
                        return self
            except Exception:
                time.sleep(0.02)
        self.__exit__(None, None, None)
        raise RuntimeError("blood-browser serve did not become ready")

    def render(self, url: str, *, proxy: str | None = None, no_proxy: list[str] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "url": url,
            "outputs": ["markdown", "html", "text"],
            "json": True,
            "timings": True,
            "session": "bench-pool",
        }
        if proxy:
            payload["proxy"] = proxy
        if no_proxy:
            payload["no_proxy"] = no_proxy
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/render",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        t0 = time.perf_counter()
        try:
            with _NO_PROXY_OPENER.open(req, timeout=35.0) as resp:
                parsed = json.loads(resp.read().decode("utf-8", errors="replace"))
            wall_ms = (time.perf_counter() - t0) * 1000.0
        except Exception as exc:
            return {
                "ok": False,
                "wall_ms": (time.perf_counter() - t0) * 1000.0,
                "timeout": "timed out" in str(exc).lower(),
                "error": type(exc).__name__,
                "md_bytes": 0,
                "notes": [],
            }
        data = parsed.get("data") if isinstance(parsed.get("data"), dict) else {}
        md = data.get("markdown") if isinstance(data.get("markdown"), str) else ""
        notes = [str(n) for n in (parsed.get("notes") or [])] if isinstance(parsed.get("notes"), list) else []
        timed_out = any("cutoff" in n.lower() or "gave up waiting" in n.lower() for n in notes)
        return {
            "ok": True,
            "wall_ms": wall_ms,
            "timeout": timed_out,
            "error": "",
            "md_bytes": len(md.encode("utf-8")),
            "notes": notes,
        }

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is not None and self._proc.poll() is None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2.0)
            except Exception:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=1.0)
                except Exception:
                    pass
        self._proc = None


def _collect_runs(n: int, fn: Callable[[int], dict[str, Any]]) -> dict[str, Any]:
    walls: list[float] = []
    md_bytes: list[int] = []
    notes: list[str] = []
    errors: list[str] = []
    timeouts = 0
    for i in range(n):
        r = fn(i)
        walls.append(float(r.get("wall_ms", 0.0)))
        md_bytes.append(int(r.get("md_bytes", 0)))
        if r.get("timeout"):
            timeouts += 1
        if r.get("error"):
            errors.append(str(r["error"]))
        for note in r.get("notes") or []:
            notes.append(str(note))
    return summarize_timings(walls, md_bytes_list=md_bytes, notes=notes, errors=errors, timeouts=timeouts)


def run_benchmark(
    *,
    urls: list[str] | None = None,
    runs: int = 3,
    profiles: list[str] | None = None,
    compare_sprawl: bool = False,
    skip_serve: bool = False,
    skip_guard: bool = False,
    allow_private: bool = False,
    binary: Path | None = None,
    raw_cli_fn: Callable[[str, str, list[str] | None], dict[str, Any]] | None = None,
    serve_fn: Callable[[str], dict[str, Any]] | None = None,
    guard_fetch_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run repeatable same-URL benchmarks and return structured honest receipts."""
    target_urls = list(urls or DEFAULT_URLS)
    if not allow_private:
        gate_errors = _check_urls_public(target_urls)
        if gate_errors:
            raise ValueError("Blocked by safety gate: " + "; ".join(gate_errors))

    prof_list = list(profiles if profiles is not None else ["static", "auto"])
    bin_path = binary or _resolve_binary()
    if raw_cli_fn is None and bin_path is None:
        raise RuntimeError("Blood Browser binary not found.")

    proxy, no_proxy = _resolve_proxy()
    bb_version = None
    if bin_path is not None:
        try:
            p = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, timeout=5)
            if p.returncode == 0:
                bb_version = p.stdout.strip()
        except Exception:
            pass

    guard_mod = None if skip_guard else (_try_import_guard_module("runner") if guard_fetch_fn is None else True)
    guard_available = guard_fetch_fn is not None or guard_mod is not None

    def _call_raw(subcmd: str, url: str, extra: list[str] | None = None) -> dict[str, Any]:
        if raw_cli_fn is not None:
            return raw_cli_fn(subcmd, url, extra)
        assert bin_path is not None
        return _run_raw_cli_command(bin_path, subcmd, url, extra_args=extra, proxy=proxy)

    rows: list[dict[str, Any]] = []
    sprawl_rows: list[dict[str, Any]] = []

    # 1. Raw CLI default (settled)
    for url in target_urls:
        stats = _collect_runs(runs, lambda _i, u=url: _call_raw("render", u, ["--outputs", "markdown,html,text"]))
        rows.append({"mode": "raw_cli_default", "url": url, **stats})

    # 2. Warm `serve` (standalone)
    if not skip_serve:
        if serve_fn is not None:
            for url in target_urls:
                stats = _collect_runs(runs, lambda _i, u=url: serve_fn(u))
                rows.append({"mode": "raw_serve_warm", "url": url, **stats})
        elif bin_path is not None:
            with _StandaloneServe(bin_path, workers=2) as srv:
                for url in target_urls:
                    stats = _collect_runs(
                        runs,
                        lambda _i, u=url: srv.render(u, proxy=proxy, no_proxy=no_proxy),
                    )
                    rows.append({"mode": "raw_serve_warm", "url": url, **stats})

    # 3. blood-browser-guard profiles (cold + cached repeat) when importable
    if guard_available and not skip_guard:
        fetch_callable = guard_fetch_fn if guard_fetch_fn is not None else guard_mod.fetch_urls  # type: ignore[union-attr]
        with tempfile.TemporaryDirectory(prefix="blood-benchmark-cache-") as tmp_cache:
            for prof in prof_list:
                for url in target_urls:
                    def _guard_cold(_i: int, u: str = url, p: str = prof) -> dict[str, Any]:
                        res = fetch_callable(
                            [u],
                            outputs=("markdown", "html", "text"),
                            profile=p,
                            cache_dir=tmp_cache,
                            refresh=True,
                            allow_private=allow_private,
                        )
                        rec = (res.get("results") or [{}])[0]
                        rcpt = rec.get("receipt") or {}
                        wall = float(res.get("summary", {}).get("wall_ms", rcpt.get("wall_ms", 0.0)))
                        return {
                            "ok": bool(rec.get("ok")),
                            "wall_ms": wall,
                            "timeout": bool(rcpt.get("profile_escalated") or rec.get("error_code") == "timeout"),
                            "error": str(rec.get("error_code") or ""),
                            "md_bytes": int(rcpt.get("md_bytes", 0)),
                            "notes": list(rcpt.get("notes") or []),
                        }

                    cold_stats = _collect_runs(runs, _guard_cold)
                    rows.append({"mode": f"guard_cold_{prof}", "url": url, **cold_stats})

                    def _guard_cached(_i: int, u: str = url, p: str = prof) -> dict[str, Any]:
                        res = fetch_callable(
                            [u],
                            outputs=("markdown", "html", "text"),
                            profile=p,
                            cache_dir=tmp_cache,
                            allow_private=allow_private,
                        )
                        rec = (res.get("results") or [{}])[0]
                        rcpt = rec.get("receipt") or {}
                        # Measure full end-to-end fetch_urls wall time (gate + key + cache read)
                        wall = float(res.get("summary", {}).get("wall_ms", rcpt.get("wall_ms", 0.0)))
                        return {
                            "ok": bool(rec.get("ok")),
                            "wall_ms": wall,
                            "timeout": False,
                            "error": str(rec.get("error_code") or ""),
                            "md_bytes": int(rcpt.get("md_bytes", 0)),
                            "notes": list(rcpt.get("notes") or []),
                        }

                    cached_stats = _collect_runs(runs, _guard_cached)
                    rows.append({"mode": f"guard_cached_{prof}", "url": url, **cached_stats})

    # 4. Output sprawl comparison: 5 separate raw CLI commands vs 1 multi-output call
    if compare_sprawl:
        for url in target_urls:
            parts: dict[str, float] = {}
            total_sprawl = 0.0
            for cmd in ("markdown", "html", "text", "links", "metadata"):
                r = _call_raw(cmd, url, None)
                parts[cmd] = round(float(r.get("wall_ms", 0.0)), 2)
                total_sprawl += float(r.get("wall_ms", 0.0))

            if guard_available and not skip_guard:
                fetch_callable = guard_fetch_fn if guard_fetch_fn is not None else guard_mod.fetch_urls  # type: ignore[union-attr]
                with tempfile.TemporaryDirectory(prefix="blood-benchmark-sprawl-") as tmp_c:
                    res = fetch_callable(
                        [url],
                        outputs=("markdown", "html", "text", "links", "metadata"),
                        profile="auto",
                        cache_dir=tmp_c,
                        no_cache=True,
                        allow_private=allow_private,
                    )
                    single_ms = round(float(res.get("summary", {}).get("wall_ms", 0.0)), 2)
                    single_mode = "guard_single_multi_output"
            else:
                r1 = _call_raw("render", url, ["--outputs", "markdown,html,text"])
                single_ms = round(float(r1.get("wall_ms", 0.0)), 2)
                single_mode = "raw_single_render_3outputs"

            sprawl_rows.append(
                {
                    "url": url,
                    "five_separate_total_ms": round(total_sprawl, 2),
                    "five_separate_parts_ms": parts,
                    "single_mode": single_mode,
                    "single_wall_ms": single_ms,
                    "speedup_ratio": round(total_sprawl / single_ms, 2) if single_ms > 0 else 0.0,
                }
            )

    report = {
        "tool": "blood-browser-benchmark",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpus": os.cpu_count(),
            "blood_browser_version": bb_version,
            "proxy_configured": bool(proxy),
            "blood_browser_guard_available": guard_available and not skip_guard,
        },
        "config": {
            "urls": target_urls,
            "runs": runs,
            "profiles": prof_list,
            "compare_sprawl": compare_sprawl,
        },
        "rows": rows,
        "sprawl": sprawl_rows,
    }
    validate_report(report)
    return report


def validate_report(report: dict[str, Any]) -> None:
    """Enforce honest reporting invariants: non-empty raw arrays and valid structure."""
    if not isinstance(report.get("rows"), list) or not report["rows"]:
        raise ValueError("Benchmark report must contain at least one row.")
    for row in report["rows"]:
        raw = row.get("raw_wall_ms")
        if not isinstance(raw, list) or not raw:
            raise ValueError(f"Row {row.get('mode')}/{row.get('url')} missing non-empty raw_wall_ms.")
        if int(row.get("n", 0)) != len(raw):
            raise ValueError(f"Row {row.get('mode')}/{row.get('url')} n != len(raw_wall_ms).")


def format_markdown(report: dict[str, Any]) -> str:
    """Render honest Markdown table including raw arrays, md_bytes, timeouts, and notes."""
    lines: list[str] = [
        "# blood-browser-benchmark Report",
        "",
        f"- **Generated (UTC):** {report['generated_at_utc']}",
        f"- **Platform:** `{report['host']['platform']}` (Python `{report['host']['python']}`, {report['host']['cpus']} CPUs)",
        f"- **Blood Browser:** `{report['host'].get('blood_browser_version') or 'unknown'}` | **Proxy configured:** `{report['host']['proxy_configured']}`",
        "",
        "| Mode | URL | n | min (ms) | p50 (ms) | p95 (ms) | max (ms) | md bytes | Timeouts / Notes |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in report["rows"]:
        note_parts: list[str] = []
        if row.get("timeouts"):
            note_parts.append(f"timeouts={row['timeouts']}")
        if row.get("errors"):
            note_parts.append(f"errors={','.join(row['errors'])}")
        if row.get("notes"):
            note_parts.append("; ".join(row["notes"][:2]))
        note_str = " | ".join(note_parts) if note_parts else "—"
        lines.append(
            f"| `{row['mode']}` | `{row['url']}` | {row['n']} | {row['min_ms']} | **{row['p50_ms']}** | "
            f"{row['p95_ms']} | {row['max_ms']} | {row.get('md_bytes_median', 0)} | {note_str} |"
        )

    if report.get("sprawl"):
        lines.extend(
            [
                "",
                "## Output Sprawl (5 Separate Commands vs 1 Render)",
                "",
                "| URL | 5x Separate (ms) | Single Render (ms) | Mode | Ratio |",
                "|---|---:|---:|---|---:|",
            ]
        )
        for s in report["sprawl"]:
            lines.append(
                f"| `{s['url']}` | {s['five_separate_total_ms']} | **{s['single_wall_ms']}** | "
                f"`{s['single_mode']}` | {s['speedup_ratio']}x |"
            )

    lines.append("")
    return "\n".join(lines)
