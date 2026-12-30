"""Stdlib RFC6455 WebSocket + HTTP client for authenticated ephemeral `blood-browser serve --cdp`.

Security invariants:
- Binds strictly `127.0.0.1` on an ephemeral free port.
- Passes a per-session random `BLOOD_BROWSER_TOKEN` via subprocess `env` ONLY (never CLI argv).
- NEVER passes `--user-data-dir` (prevents plaintext `blood-storage.json` on disk).
- Bypasses egress proxy for loopback HTTP discovery (`ProxyHandler({})`).
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import socket
import struct
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from blood_browser_guard.config import resolve_binary, resolve_proxy
from blood_browser_guard.gate import _check_host_private
from blood_browser_guard.profile_models import redact_secret_values

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def proxy_host_is_private(proxy: str | None) -> bool:
    """Return True if an explicitly configured proxy URL resolves to a private/non-public IP."""
    if not proxy:
        return False
    host = (urlsplit(proxy).hostname or "").strip()
    if not host:
        return False
    is_priv, _ = _check_host_private(host, resolve_dns=True)
    return is_priv


class CDPError(RuntimeError):
    """Raised when an ephemeral Blood Browser CDP session or command fails."""


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _WebSocketClient:
    """Minimal stdlib RFC 6455 WebSocket client over loopback TCP."""

    def __init__(self, ws_url: str, *, bearer_token: str, timeout: float = 15.0) -> None:
        self.ws_url = ws_url
        self._bearer_token = bearer_token
        self.timeout = timeout
        self._sock: socket.socket | None = None
        self._buf = bytearray()

    def connect(self) -> None:
        parsed = urlsplit(self.ws_url)
        if parsed.scheme != "ws":
            raise CDPError(f"Unsupported CDP WebSocket scheme: {parsed.scheme!r}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        sock = socket.create_connection((host, port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        self._sock = sock

        ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        if self._bearer_token:
            req_lines.append(f"Authorization: Bearer {self._bearer_token}")
        req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")
        sock.sendall(req_bytes)

        header_end = -1
        while header_end == -1:
            chunk = sock.recv(4096)
            if not chunk:
                self.close()
                raise CDPError("CDP WebSocket closed before HTTP 101 handshake completed.")
            self._buf.extend(chunk)
            header_end = self._buf.find(b"\r\n\r\n")
            if len(self._buf) > 65536:
                self.close()
                raise CDPError("CDP WebSocket handshake header too large.")

        header_raw = bytes(self._buf[:header_end]).decode("latin-1", errors="replace")
        del self._buf[: header_end + 4]
        status_line = header_raw.splitlines()[0] if header_raw else ""
        if " 101 " not in status_line:
            self.close()
            raise CDPError(f"CDP WebSocket handshake rejected: {status_line}")

    def _read_exact(self, n: int) -> bytes:
        assert self._sock is not None
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise CDPError("CDP WebSocket connection closed unexpectedly.")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._sock is None:
            raise CDPError("CDP WebSocket is not connected.")
        first_byte = 0x80 | (opcode & 0x0F)
        mask_key = secrets.token_bytes(4)
        length = len(payload)
        header = bytearray([first_byte])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)
        masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self, timeout: float | None = None) -> str:
        if self._sock is None:
            raise CDPError("CDP WebSocket is not connected.")
        old_timeout = self._sock.gettimeout()
        if timeout is not None:
            self._sock.settimeout(timeout)
        try:
            fragments: list[bytes] = []
            while True:
                b1, b2 = self._read_exact(2)
                fin = bool(b1 & 0x80)
                opcode = b1 & 0x0F
                masked = bool(b2 & 0x80)
                length = b2 & 0x7F
                if length == 126:
                    length = struct.unpack("!H", self._read_exact(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", self._read_exact(8))[0]
                mask_key = self._read_exact(4) if masked else b""
                payload = self._read_exact(length) if length else b""
                if masked:
                    payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))

                if opcode == 0x9:  # Ping
                    self._send_frame(0xA, payload)
                    continue
                if opcode == 0xA:  # Pong
                    continue
                if opcode == 0x8:  # Close
                    raise CDPError("CDP WebSocket closed by server.")
                if opcode in (0x1, 0x0):
                    fragments.append(payload)
                    if fin:
                        return b"".join(fragments).decode("utf-8", errors="replace")
        except socket.timeout as exc:
            raise CDPError("Timed out waiting for CDP WebSocket response.") from exc
        finally:
            if self._sock is not None:
                self._sock.settimeout(old_timeout)

    def close(self) -> None:
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class CDPClient:
    """Minimal stdlib JSON-RPC over RFC6455 WebSocket client for Blood Browser CDP."""

    def __init__(self, ws_url: str, *, bearer_token: str, timeout: float = 15.0) -> None:
        self.ws_url = ws_url
        self._bearer_token = bearer_token
        self.timeout = timeout
        self._ws = _WebSocketClient(ws_url, bearer_token=bearer_token, timeout=timeout)
        self._next_id = 0

    def connect(self) -> None:
        self._ws.connect()

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        self._next_id += 1
        req_id = self._next_id
        payload: dict[str, Any] = {"id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._ws.send_text(json.dumps(payload, separators=(",", ":")))

        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CDPError(f"CDP call {method!r} timed out.")
            raw = self._ws.recv_text(timeout=remaining)
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("id") != req_id:
                continue
            if "error" in msg:
                err_msg = redact_secret_values(
                    str(msg["error"]),
                    (self._bearer_token,) if self._bearer_token else (),
                )
                raise CDPError(f"CDP {method} error: {err_msg}")
            result = msg.get("result")
            return result if isinstance(result, dict) else {}

    def close(self) -> None:
        self._ws.close()


class CDPSessionManager:
    """Context manager managing an authenticated ephemeral `blood-browser serve --cdp --shared`."""

    def __init__(
        self,
        *,
        binary: Path | None = None,
        allow_private: bool = False,
        allow_private_proxy: bool = False,
        proxy: str | None = None,
        no_proxy: tuple[str, ...] = (),
        ready_timeout: float = 10.0,
    ) -> None:
        self.binary = binary
        self.allow_private = allow_private
        self.allow_private_proxy = allow_private_proxy
        self.proxy = proxy
        self.no_proxy = no_proxy
        self.ready_timeout = ready_timeout
        self.port: int = 0
        self.token: str = ""
        self.used_private_proxy_flag: bool = False
        self._proc: subprocess.Popen[str] | None = None
        self._client: CDPClient | None = None

    def _discover_ws_url(self) -> str:
        url = f"http://127.0.0.1:{self.port}/json/list"
        deadline = time.monotonic() + self.ready_timeout
        last_err = ""
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                stderr_out = ""
                if self._proc.stderr is not None:
                    try:
                        stderr_out = self._proc.stderr.read()
                    except Exception:
                        pass
                raise CDPError(
                    f"blood-browser serve --cdp exited prematurely (rc={self._proc.returncode}): "
                    f"{redact_secret_values(stderr_out.strip(), (self.token,))}"
                )
            req = urllib.request.Request(
                url,
                headers={"Authorization": f"Bearer {self.token}"},
                method="GET",
            )
            try:
                with _NO_PROXY_OPENER.open(req, timeout=1.5) as resp:
                    if resp.status == 200:
                        targets = json.loads(resp.read().decode("utf-8", errors="replace"))
                        if isinstance(targets, list) and targets:
                            ws_url = str(targets[0].get("webSocketDebuggerUrl") or "")
                            if ws_url:
                                return ws_url
            except Exception as exc:
                last_err = str(exc)
            time.sleep(0.08)
        raise CDPError(
            f"Timed out waiting for blood-browser serve --cdp on 127.0.0.1:{self.port}: "
            f"{redact_secret_values(last_err, (self.token,))}"
        )

    def __enter__(self) -> CDPClient:
        bin_path = self.binary or resolve_binary()
        if bin_path is None:
            raise CDPError("Blood Browser binary not found.")

        self.port = _find_free_port()
        self.token = secrets.token_hex(32)

        proxy = self.proxy
        no_proxy_list = list(self.no_proxy)
        if proxy is None:
            env_proxy, env_no_proxy = resolve_proxy()
            proxy = env_proxy
            if not no_proxy_list:
                no_proxy_list = env_no_proxy

        cmd = [
            str(bin_path),
            "serve",
            "--cdp",
            "--shared",
            "--host=127.0.0.1",
            f"--port={self.port}",
        ]
        # Upstream Blood Browser 0.1.12 serve --cdp with BLOOD_BROWSER_TOKEN blocks
        # private-IP egress proxies (e.g. RFC1918/198.19.0.1) unless --allow-private-networks
        # is passed. Never enable it silently: require explicit allow_private or allow_private_proxy.
        enable_private_net = bool(self.allow_private)
        self.used_private_proxy_flag = False
        if not enable_private_net and self.allow_private_proxy and proxy and proxy_host_is_private(proxy):
            enable_private_net = True
            self.used_private_proxy_flag = True
        if enable_private_net:
            cmd.append("--allow-private-networks")
        if proxy:
            cmd.append(f"--proxy-server={proxy}")
            if self.allow_private:
                bypass_items = list(dict.fromkeys(["127.0.0.1", "localhost", *no_proxy_list]))
            else:
                bypass_items = list(dict.fromkeys(no_proxy_list))
            if bypass_items:
                cmd.append(f"--proxy-bypass-list={','.join(bypass_items)}")

        env = dict(os.environ)
        env["BLOOD_BROWSER_TOKEN"] = self.token

        self._proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ws_url = self._discover_ws_url()
            client = CDPClient(ws_url, bearer_token=self.token)
            client.connect()
            self._client = client
            return client
        except Exception:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None
        if self._proc is not None:
            proc = self._proc
            self._proc = None
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            finally:
                if proc.stderr is not None:
                    try:
                        proc.stderr.close()
                    except OSError:
                        pass
