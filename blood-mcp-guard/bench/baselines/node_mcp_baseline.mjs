#!/usr/bin/env node
/**
 * Zero-dependency Node v24 dual-protocol MCP stdio baseline.
 * Implements the exact same 6 generic tools as `blood-mcp-guard --preset bench`.
 * Note: No external `@modelcontextprotocol/sdk` is installed locally, making this
 * the fastest possible Node stdio baseline.
 */
import crypto from "node:crypto";
import readline from "node:readline";

const SERVER_INFO = { name: "node-mcp-baseline", version: "0.1.0" };
const MODERN_VERSION = "2026-07-28";
const LEGACY_VERSION = "2024-11-05";

const TOOLS = [
  {
    name: "noop",
    description: "Protocol-floor no-op tool.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "echo",
    description: "Small-payload echo tool.",
    inputSchema: {
      type: "object",
      properties: { text: { type: "string" } },
      required: ["text"],
      additionalProperties: false,
    },
  },
  {
    name: "echo_large",
    description: "1 MiB payload echo tool.",
    inputSchema: {
      type: "object",
      properties: { payload: { type: "string" } },
      required: ["payload"],
      additionalProperties: false,
    },
  },
  {
    name: "hash_sha256",
    description: "SHA-256 digest tool.",
    inputSchema: {
      type: "object",
      properties: { payload: { type: "string" } },
      required: ["payload"],
      additionalProperties: false,
    },
  },
  {
    name: "guard_check",
    description: "Default-deny URL/SSRF/secret/JS safety gate.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string" },
        script: { type: "string" },
        allow_private: { type: "boolean" },
        allow_unsafe: { type: "boolean" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "batch_call",
    description: "Deduplicated batch tool runner.",
    inputSchema: {
      type: "object",
      properties: { calls: { type: "array" }, dedupe: { type: "boolean" } },
      required: ["calls"],
      additionalProperties: false,
    },
  },
];

const SECRET_PARAMS = new Set([
  "token", "api_key", "apikey", "key", "secret", "password", "passwd",
  "auth", "access_token", "refresh_token", "session", "session_id",
  "sessionid", "jwt", "bearer", "client_secret", "private_key", "sig",
]);

function isPrivateHost(host) {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (!h || h === "localhost" || h === "127.0.0.1" || h === "::1") return true;
  if (h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".localhost")) return true;
  if (h.startsWith("10.") || h.startsWith("127.") || h.startsWith("169.254.") || h.startsWith("192.168.")) return true;
  if (h.startsWith("100.64.") || h.startsWith("172.16.")) return true;
  return false;
}

function evalGuard(args) {
  const findings = [];
  const allowPrivate = Boolean(args.allow_private);
  const allowUnsafe = Boolean(args.allow_unsafe);
  if (typeof args.url === "string") {
    try {
      const u = new URL(args.url);
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        findings.push({ rule: "BG-URL-001", severity: "critical" });
      }
      if (!allowPrivate && isPrivateHost(u.hostname)) {
        findings.push({ rule: "BG-URL-002", severity: "critical" });
      }
      if (u.username || u.password) {
        findings.push({ rule: "BG-URL-003", severity: "critical" });
      }
      for (const k of u.searchParams.keys()) {
        if (SECRET_PARAMS.has(k.toLowerCase())) {
          findings.push({ rule: "BG-URL-004", severity: "high" });
        }
      }
    } catch {
      findings.push({ rule: "BG-URL-001", severity: "critical" });
    }
  }
  if (typeof args.script === "string") {
    const lo = args.script.toLowerCase();
    if (lo.includes("document.cookie")) findings.push({ rule: "BG-JS-001", severity: "critical" });
    if (lo.includes("fetch(")) findings.push({ rule: "BG-JS-003", severity: "high" });
  }
  let score = 100;
  for (const f of findings) {
    score = Math.max(0, score - (f.severity === "critical" ? 45 : 30));
  }
  return { allowed: allowUnsafe ? true : findings.length === 0, score, findings };
}

function runTool(name, args) {
  if (name === "noop") return ['{"ok":true}', false];
  if (name === "echo") return [JSON.stringify({ text: args.text }), false];
  if (name === "echo_large") {
    const payload = args.payload;
    return [JSON.stringify({ bytes: Buffer.byteLength(payload, "utf8"), zero_copy_scan: false, payload }), false];
  }
  if (name === "hash_sha256") {
    const buf = Buffer.from(args.payload, "utf8");
    const hex = crypto.createHash("sha256").update(buf).digest("hex");
    return [JSON.stringify({ bytes: buf.length, zero_copy_scan: false, sha256: hex }), false];
  }
  if (name === "guard_check") return [JSON.stringify(evalGuard(args)), false];
  if (name === "batch_call") {
    const calls = args.calls || [];
    const dedupe = args.dedupe !== false;
    const seen = new Map();
    const results = [];
    let executed = 0, deduped = 0, failed = 0;
    for (let i = 0; i < calls.length; i++) {
      const item = calls[i];
      const tname = item.tool;
      const targs = item.arguments || {};
      const key = dedupe
        ? crypto.createHash("sha256").update(tname + "\0" + JSON.stringify(targs)).digest("hex")
        : String(i);
      let outText, isErr, isDup;
      if (seen.has(key)) {
        [outText, isErr] = seen.get(key);
        deduped++;
        isDup = true;
      } else {
        [outText, isErr] = runTool(tname, targs);
        seen.set(key, [outText, isErr]);
        executed++;
        isDup = false;
      }
      if (isErr) failed++;
      results.push({ index: i, tool: tname, ok: !isErr, deduped: isDup, cached: isDup, output: outText });
    }
    return [JSON.stringify({ total: calls.length, executed, deduped, failed, results }), false];
  }
  return [`unknown tool '${name}'`, true];
}

function isModern(params) {
  return params && params._meta && params._meta["io.modelcontextprotocol/protocolVersion"] === MODERN_VERSION;
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (rawLine) => {
  const line = rawLine.trim();
  if (!line) return;
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
    return;
  }
  if (msg.id === undefined || msg.id === null) return;
  const params = msg.params || {};
  const modern = isModern(params);
  let resp;
  if (msg.method === "server/discover") {
    resp = {
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        resultType: "complete",
        supportedVersions: [MODERN_VERSION],
        capabilities: { tools: {} },
        ttlMs: 60000,
        cacheScope: "private",
        _meta: { "io.modelcontextprotocol/serverInfo": SERVER_INFO },
      },
    };
  } else if (msg.method === "initialize") {
    resp = {
      jsonrpc: "2.0",
      id: msg.id,
      result: { protocolVersion: LEGACY_VERSION, capabilities: { tools: {} }, serverInfo: SERVER_INFO },
    };
  } else if (msg.method === "ping") {
    resp = { jsonrpc: "2.0", id: msg.id, result: {} };
  } else if (msg.method === "tools/list") {
    const result = { tools: TOOLS };
    if (modern) {
      result.resultType = "complete";
      result.ttlMs = 60000;
      result.cacheScope = "private";
      result._meta = { "io.modelcontextprotocol/serverInfo": SERVER_INFO };
    }
    resp = { jsonrpc: "2.0", id: msg.id, result };
  } else if (msg.method === "tools/call") {
    const [text, isErr] = runTool(params.name || "", params.arguments || {});
    const result = { content: [{ type: "text", text }], isError: isErr };
    if (modern) {
      result.resultType = "complete";
      result._meta = { "io.modelcontextprotocol/serverInfo": SERVER_INFO };
    }
    resp = { jsonrpc: "2.0", id: msg.id, result };
  } else {
    resp = { jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `Method not found: ${msg.method}` } };
  }
  process.stdout.write(JSON.stringify(resp) + "\n");
});
