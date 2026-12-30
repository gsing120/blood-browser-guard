"""Extraction engine: blood-browser-guard cached fetch -> preset or local --spec -> schema validation."""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

from blood_browser_extract.presets import PRESETS, run_preset
from blood_browser_extract.validator import validate_data

MAX_CLI_HTML_BYTES = 120_000


def _load_guard() -> tuple[Any, Any, Any]:
    try:
        runner = importlib.import_module("blood_browser_guard.runner")
        config = importlib.import_module("blood_browser_guard.config")
        extractors = importlib.import_module("blood_browser_guard.extractors")
        return runner, config, extractors
    except ImportError:
        sibling = Path(__file__).resolve().parents[2] / "blood-browser-guard"
        if sibling.is_dir() and (sibling / "blood_browser_guard").is_dir():
            if str(sibling) not in sys.path:
                sys.path.insert(0, str(sibling))
            runner = importlib.import_module("blood_browser_guard.runner")
            config = importlib.import_module("blood_browser_guard.config")
            extractors = importlib.import_module("blood_browser_guard.extractors")
            return runner, config, extractors
        raise RuntimeError(
            "blood-browser-extract requires blood-browser-guard (install blood-browser-guard or run from the blood-tools workspace)."
        )


def run_local_spec(
    html: str,
    base_url: str,
    spec: dict[str, Any],
    *,
    binary: Path | None = None,
) -> dict[str, Any]:
    """Run a custom Blood Browser `--spec` locally against cached HTML (zero extra network)."""
    _runner, config, _extractors = _load_guard()
    html_bytes = len(html.encode("utf-8"))
    if html_bytes > MAX_CLI_HTML_BYTES:
        raise RuntimeError(
            f"Cached HTML ({html_bytes} bytes) exceeds safe CLI --html argv limit ({MAX_CLI_HTML_BYTES} bytes); "
            "use a built-in preset or scope the fetch with --selector."
        )

    bin_path = binary or config.resolve_binary()
    if bin_path is None:
        raise RuntimeError("Blood Browser binary not found for local --spec extraction.")

    cmd = [
        str(bin_path),
        "extract",
        "--no-js",
        "--spec",
        json.dumps(spec),
        "--html",
        html,
        "--json",
        base_url,
    ]
    env = os.environ.copy()
    env["BLOOD_BROWSER_NO_UPDATE_NOTIFIER"] = "1"
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=15.0)
    if proc.returncode != 0:
        err = config.redact_proxy(proc.stderr.strip() or proc.stdout.strip())
        raise RuntimeError(f"blood-browser extract exited {proc.returncode}: {err}")
    parsed = json.loads(proc.stdout)
    data = parsed.get("data")
    if isinstance(data, dict):
        return data
    return {"data": data}


def extract_from_url(
    url: str,
    *,
    preset: str | None = None,
    spec: dict[str, Any] | None = None,
    schema: dict[str, Any] | None = None,
    validate: bool = True,
    profile: str = "auto",
    cache_dir: Path | str | None = None,
    no_cache: bool = False,
    refresh: bool = False,
    allow_private: bool = False,
    allow_unsafe: bool = False,
    fetch_fn: Callable[..., dict[str, Any]] | None = None,
    local_spec_fn: Callable[[str, str, dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Fetch via blood-browser-guard (one render, cached) and extract via preset or local --spec."""
    if not preset and spec is None:
        preset = "article"

    runner, _config, extractors = _load_guard()
    fetcher = fetch_fn if fetch_fn is not None else runner.fetch_urls

    res = fetcher(
        [url],
        outputs=("markdown", "html", "text", "links", "metadata", "tables", "headings"),
        profile=profile,
        cache_dir=cache_dir,
        no_cache=no_cache,
        refresh=refresh,
        allow_private=allow_private,
        allow_unsafe=allow_unsafe,
    )
    if res.get("gate_blocked"):
        return {
            "ok": False,
            "gate_blocked": True,
            "exit_code": 2,
            "gate": res.get("gate"),
            "error": "Blocked by blood-browser-guard safety gate.",
        }

    results = res.get("results") or []
    if not results or not results[0].get("ok"):
        err = results[0].get("error") if results else res.get("error", "fetch failed")
        return {"ok": False, "exit_code": 2, "error": str(err)}

    rec = results[0]
    raw_data = rec.get("data") or {}
    html = str(raw_data.get("html") or "")
    markdown = str(raw_data.get("markdown") or "")
    text = str(raw_data.get("text") or "")
    resolved_url = str(rec.get("url") or url)

    links = raw_data.get("links") if "links" in raw_data else extractors.extract_links(html, resolved_url)
    metadata = raw_data.get("metadata") if "metadata" in raw_data else extractors.extract_metadata(html, resolved_url)
    tables = raw_data.get("tables") if "tables" in raw_data else extractors.extract_tables(html)
    headings = raw_data.get("headings") if "headings" in raw_data else extractors.extract_headings(html)

    active_schema = schema
    if spec is not None:
        spec_runner = local_spec_fn if local_spec_fn is not None else run_local_spec
        extracted = spec_runner(html, resolved_url, spec)
        mode = "spec"
    else:
        assert preset is not None
        extracted = run_preset(
            preset,
            url=resolved_url,
            html=html,
            markdown=markdown,
            text=text,
            links=links,
            metadata=metadata,
            tables=tables,
            headings=headings,
            title=str(rec.get("title") or ""),
        )
        mode = f"preset:{preset}"
        if active_schema is None:
            active_schema = PRESETS[preset.strip().lower()]["schema"]

    validation = validate_data(extracted, active_schema) if validate else {"valid": True, "errors": []}
    valid = bool(validation["valid"])
    return {
        "ok": valid,
        "exit_code": 0 if valid else 1,
        "url": resolved_url,
        "mode": mode,
        "data": extracted,
        "validation": validation,
        "receipt": rec.get("receipt") or {},
    }
