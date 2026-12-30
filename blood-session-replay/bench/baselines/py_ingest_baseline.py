#!/usr/bin/env python3
"""Minimal Python 3.12 stdlib ingestion baseline speaking bsr/v1 (zlib append-only store)."""
import argparse
import gzip
import hashlib
import json
import os
import struct
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
STATE = {"sessions": {}, "events": 0, "raw_bytes": 0, "stored_bytes": 0}
DATA_DIR = "./data_py"


def encode_bsr1(payload: bytes) -> bytes:
    comp = zlib.compress(payload, level=6)
    digest = hashlib.sha256(payload).digest()[:8]
    hdr = struct.pack("<4sBBHII", b"BSR1", 1, 2, 0, len(payload), len(comp)) + digest
    return hdr + comp


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, code: int, obj: dict):
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            with LOCK:
                self._send_json(200, {
                    "status": "ok",
                    "baseline": "python3.12-stdlib",
                    "sessions": len(STATE["sessions"]),
                    "events": STATE["events"],
                    "raw_bytes": STATE["raw_bytes"],
                    "stored_bytes": STATE["stored_bytes"],
                })
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/v1/ingest":
            self._send_json(404, {"error": "not_found"})
            return
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n)
        if "gzip" in (self.headers.get("Content-Encoding") or "").lower():
            raw = gzip.decompress(raw)
        batch = json.loads(raw.decode("utf-8"))
        if batch.get("consent") != "granted":
            self._send_json(403, {"error": "consent_required"})
            return
        sid = batch["session_id"]
        frame = encode_bsr1(raw)
        p = os.path.join(DATA_DIR, "sessions", f"{sid}.bsr")
        with LOCK:
            with open(p, "ab") as f:
                f.write(frame)
            STATE["sessions"][sid] = STATE["sessions"].get(sid, 0) + len(batch.get("events", []))
            STATE["events"] += len(batch.get("events", []))
            STATE["raw_bytes"] += len(raw)
            STATE["stored_bytes"] += len(frame)
        self._send_json(202, {"accepted": True, "session_id": sid, "stored_bytes": len(frame)})


def main():
    global DATA_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8091)
    ap.add_argument("--data-dir", required=True)
    args = ap.parse_args()
    DATA_DIR = args.data_dir
    os.makedirs(os.path.join(DATA_DIR, "sessions"), exist_ok=True)
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
