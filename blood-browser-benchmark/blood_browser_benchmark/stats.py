"""Honest percentile and summary statistics for benchmark timings."""

from __future__ import annotations

from typing import Any, Sequence


def percentile(values: Sequence[float], pct: float) -> float:
    """Linear-interpolated percentile (pct in 0..100) matching numpy/PLAN.md."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(ordered) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    frac = rank - lo
    val = ordered[lo] + (ordered[hi] - ordered[lo]) * frac
    return round(val, 2)


def summarize_timings(
    raw_wall_ms: Sequence[float],
    *,
    md_bytes_list: Sequence[int] | None = None,
    notes: Sequence[str] | None = None,
    errors: Sequence[str] | None = None,
    timeouts: int = 0,
) -> dict[str, Any]:
    """Summarize raw wall-clock timings without hiding raw arrays, byte deltas, or failures."""
    raw = [round(float(x), 2) for x in raw_wall_ms]
    summary: dict[str, Any] = {
        "n": len(raw),
        "min_ms": round(min(raw), 2) if raw else 0.0,
        "p50_ms": percentile(raw, 50.0),
        "p95_ms": percentile(raw, 95.0),
        "max_ms": round(max(raw), 2) if raw else 0.0,
        "raw_wall_ms": raw,
        "timeouts": int(timeouts),
        "errors": list(errors or []),
        "notes": sorted({n for n in (notes or []) if n}),
    }
    if md_bytes_list is not None:
        bs = [int(b) for b in md_bytes_list]
        summary["md_bytes"] = bs
        summary["md_bytes_median"] = int(percentile([float(b) for b in bs], 50.0)) if bs else 0
    return summary
