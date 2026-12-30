#!/usr/bin/env node
// Minimal zero-dep Node v24 ingestion baseline speaking bsr/v1 (zlib append-only store).
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import zlib from "node:zlib";

const args = process.argv.slice(2);
let host = "127.0.0.1";
let port = 8092;
let dataDir = "./data_node";
for (let i = 0; i < args.length; i += 2) {
  if (args[i] === "--host") host = args[i + 1];
  else if (args[i] === "--port") port = parseInt(args[i + 1], 10);
  else if (args[i] === "--data-dir") dataDir = args[i + 1];
}

const sessDir = path.join(dataDir, "sessions");
fs.mkdirSync(sessDir, { recursive: true });

const sessions = new Map();
let totalEvents = 0;
let rawBytes = 0;
let storedBytes = 0;

function encodeBsr1(buf) {
  const comp = zlib.deflateSync(buf, { level: 6 });
  const digest = crypto.createHash("sha256").update(buf).digest().subarray(0, 8);
  const hdr = Buffer.alloc(24);
  hdr.write("BSR1", 0, 4, "ascii");
  hdr.writeUInt8(1, 4);
  hdr.writeUInt8(2, 5);
  hdr.writeUInt16LE(0, 6);
  hdr.writeUInt32LE(buf.length, 8);
  hdr.writeUInt32LE(comp.length, 12);
  digest.copy(hdr, 16);
  return Buffer.concat([hdr, comp]);
}

function sendJson(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(code, { "Content-Type": "application/json", "Content-Length": body.length });
  res.end(body);
}

const server = http.createServer((req, res) => {
  if (req.method === "GET" && req.url === "/health") {
    return sendJson(res, 200, {
      status: "ok",
      baseline: "node-v24-stdlib",
      sessions: sessions.size,
      events: totalEvents,
      raw_bytes: rawBytes,
      stored_bytes: storedBytes,
    });
  }
  if (req.method === "POST" && req.url === "/v1/ingest") {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        let raw = Buffer.concat(chunks);
        if ((req.headers["content-encoding"] || "").toLowerCase().includes("gzip")) {
          raw = zlib.gunzipSync(raw);
        }
        const batch = JSON.parse(raw.toString("utf8"));
        if (batch.consent !== "granted") {
          return sendJson(res, 403, { error: "consent_required" });
        }
        const sid = batch.session_id;
        const frame = encodeBsr1(raw);
        fs.appendFileSync(path.join(sessDir, `${sid}.bsr`), frame);
        const evn = (batch.events || []).length;
        sessions.set(sid, (sessions.get(sid) || 0) + evn);
        totalEvents += evn;
        rawBytes += raw.length;
        storedBytes += frame.length;
        sendJson(res, 202, { accepted: true, session_id: sid, stored_bytes: frame.length });
      } catch (e) {
        sendJson(res, 400, { error: "invalid_json" });
      }
    });
    return;
  }
  sendJson(res, 404, { error: "not_found" });
});

server.listen(port, host);
