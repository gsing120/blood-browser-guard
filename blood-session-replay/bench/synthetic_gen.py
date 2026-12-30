#!/usr/bin/env python3
"""Deterministic synthetic session workload generator for blood-session-replay benchmarks.

Generates 200 synthetic sessions (seed=42, zero real-user data), ~1,000 HTTP batches,
~30,000 events, ~4-6 MB raw JSON with realistic DOM snapshots, mutations, mouse moves,
clicks (including rage & dead bursts), scrolls, masked inputs, and custom funnel events.
"""
import json
import random


def make_dom_snapshot(rng: random.Random) -> dict:
    """Builds a realistic ~8 KB synthetic DOM snapshot VNode tree."""
    children = []
    nid = 2
    for sec in range(6):
        sec_id = nid
        nid += 1
        sec_children = []
        for item in range(12):
            c_id = nid
            nid += 1
            t_id = nid
            nid += 1
            sec_children.append({
                "id": c_id,
                "tag": "div" if item % 3 != 0 else "button",
                "a": [
                    {"k": "class", "v": f"card item-{item % 4} sec-{sec}"},
                    {"k": "id", "v": f"el-{sec}-{item}"},
                ],
                "c": [
                    {"id": t_id, "tag": "#text", "x": f"Synthetic feature block {sec}.{item} self-hosted replay benchmark text"}
                ],
            })
        children.append({
            "id": sec_id,
            "tag": "section",
            "a": [{"k": "id", "v": f"sec-{sec}"}, {"k": "class", "v": "demo-section"}],
            "c": sec_children,
        })
    return {
        "id": 1,
        "tag": "html",
        "c": [
            {"id": nid, "tag": "body", "a": [{"k": "class", "v": "demo-body"}], "c": children}
        ],
    }


def generate_corpus(num_sessions: int = 200, seed: int = 42) -> list[bytes]:
    """Returns a list of UTF-8 JSON batch payloads (~1,000 batches, ~30,000 events)."""
    rng = random.Random(seed)
    base_snap = make_dom_snapshot(rng)
    batches: list[bytes] = []
    base_ts = 1735530000000

    for s in range(num_sessions):
        sid = f"s_syn_{s:04d}"
        pid = f"p_{s:04d}"
        path = "/demo" if s % 5 != 0 else "/demo/pricing"
        doc_h = 2400
        vp_h = 720
        target_scroll = rng.choice([30, 45, 60, 75, 90, 100])
        num_batches = rng.randint(4, 6)
        t = 0
        seq = 1

        # Batch 1: snapshot + initial moves/scroll
        ev1 = [{"t": 0, "k": "snap", "root": base_snap}]
        for _ in range(25):
            t += rng.randint(50, 120)
            x = rng.randint(60, 1200)
            y = rng.randint(80, 680)
            ev1.append({"t": t, "k": "move", "x": x, "y": y, "nx": int(x * 10000 / 1280), "ny": int(y * 10000 / doc_h)})
        t += 150
        ev1.append({"t": t, "k": "scroll", "scroll_y": 300, "depth_pct": min(target_scroll, 42), "doc_h": doc_h, "vp_h": vp_h})
        if s % 2 == 0:
            t += 100
            ev1.append({"t": t, "k": "custom", "name": "view_pricing"})

        batches.append(json.dumps({
            "v": 1, "project": "demo", "session_id": sid, "page_id": pid, "seq": seq,
            "sent_at_ms": base_ts + s * 1000, "url_path": path,
            "viewport": {"w": 1280, "h": vp_h, "dpr": 1.0},
            "doc": {"w": 1280, "h": doc_h},
            "consent": "granted", "mask_mode": "balanced", "synthetic": True,
            "events": ev1,
        }, separators=(",", ":")).encode("utf-8"))

        # Subsequent batches: moves, clicks (some rage/dead), mutations, scrolls, masked inputs
        for b in range(2, num_batches + 1):
            seq = b
            evs = []
            for _ in range(20):
                t += rng.randint(55, 140)
                x = rng.randint(80, 1180)
                y = rng.randint(100, 680)
                evs.append({"t": t, "k": "move", "x": x, "y": y, "nx": int(x * 10000 / 1280), "ny": int(y * 10000 / doc_h)})

            # Working click + DOM mutation
            t += 120
            cx = rng.randint(200, 900)
            cy = rng.randint(200, 600)
            evs.append({
                "t": t, "k": "click", "x": cx, "y": cy,
                "nx": int(cx * 10000 / 1280), "ny": int((cy + 400) * 10000 / doc_h),
                "page_y": cy + 400, "doc_h": doc_h, "target_id": 15,
                "tag": "button", "selector": "button#btn-annual", "interactive": True,
            })
            t += 60
            evs.append({"t": t, "k": "mut", "txt": [{"id": 16, "v": f"Synthetic updated price {b}"}]})

            # Rage + dead click burst on 25% of sessions in batch 2
            if b == 2 and s % 4 == 0:
                for r in range(4):
                    t += 140
                    evs.append({
                        "t": t, "k": "click", "x": 420 + r, "y": 310,
                        "nx": 3281, "ny": 1291, "page_y": 310, "doc_h": doc_h,
                        "target_id": 99, "tag": "button", "selector": "button#broken-cta", "interactive": True,
                    })
                t += 1200

            # Masked input event
            t += 150
            evs.append({"t": t, "k": "input", "target_id": 22, "input_type": "password", "len_bucket": "masked", "masked": True})

            # Scroll progress
            depth = min(target_scroll, int(target_scroll * b / num_batches))
            sy = max(0, int((depth / 100.0) * doc_h) - vp_h)
            t += 200
            evs.append({"t": t, "k": "scroll", "scroll_y": sy, "depth_pct": depth, "doc_h": doc_h, "vp_h": vp_h})

            if b == num_batches and s % 3 == 0:
                t += 100
                evs.append({"t": t, "k": "custom", "name": "click_cta"})

            batches.append(json.dumps({
                "v": 1, "project": "demo", "session_id": sid, "page_id": pid, "seq": seq,
                "sent_at_ms": base_ts + s * 1000 + b * 200, "url_path": path,
                "viewport": {"w": 1280, "h": vp_h, "dpr": 1.0},
                "doc": {"w": 1280, "h": doc_h},
                "consent": "granted", "mask_mode": "balanced", "synthetic": True,
                "events": evs,
            }, separators=(",", ":")).encode("utf-8"))

    return batches


if __name__ == "__main__":
    bs = generate_corpus()
    raw = sum(len(b) for b in bs)
    evs = sum(len(json.loads(b)["events"]) for b in bs)
    print(f"Generated {len(bs)} batches, {evs} events, {raw} raw bytes ({raw / (1024*1024):.2f} MiB)")
