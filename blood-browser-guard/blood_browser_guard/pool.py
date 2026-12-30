"""Warm `blood-browser serve` pool and direct CLI execution with fallback."""

from __future__ import annotations

import atexit
import json
import os
import signal
import socket
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from blood_browser_guard.config import default_pool_state_path, redact_proxy, resolve_binary

# Loopback opener that NEVER routes 127.0.0.1 through egress proxies
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@dataclass(frozen=True)
class RenderRequest:
    url: str
    outputs: tuple[str, ...] = ("markdown", "html", "text")
    html: str | None = None
    wait_until: str = "domcontentloaded"
    settle_ms: int = 500
    timeout_ms: int = 12000
    no_js: bool = False
    block: tuple[str, ...] = ("image", "font", "media")
    viewport: tuple[int, int] | None = None
    main_only: bool = False
    selector: str | None = None
    session: str | None = None
    proxy: str | None = None
    no_proxy: tuple[str, ...] = ()


@dataclass
class RenderResult:
    ok: bool
    url: str
    status: int = 0
    title: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    bb_timings_ms: dict[str, float] = field(default_factory=dict)
    backend: str = "cli"
    error_code: str | None = None
    error: str | None = None
    exit_code: int = 0


def convert_timings_to_ms(raw_timings: dict[str, Any] | None) -> dict[str, float]:
    """Convert Blood Browser microsecond timing keys to milliseconds."""
    if not isinstance(raw_timings, dict):
        return {}
    out: dict[str, float] = {}
    for k, v in raw_timings.items():
        if not isinstance(v, (int, float)):
            continue
        if "#n" in k or k.endswith("_count"):
            out[k] = float(v)
        else:
            out[k] = round(float(v) / 1000.0, 3)
    return out


def _classify_error(exit_code: int, err_text: str, payload: dict[str, Any] | None = None) -> str:
    if isinstance(payload, dict):
        code = payload.get("code") or payload.get("error_code")
        if isinstance(code, str) and code:
            return code
        err_obj = payload.get("error")
        if isinstance(err_obj, dict) and isinstance(err_obj.get("code"), str):
            return err_obj["code"]
    lower = err_text.lower()
    if exit_code == 5 or "timeout" in lower or "timed out" in lower:
        return "timeout"
    if "dns" in lower or "resolve" in lower:
        return "dns_failed"
    if "proxy" in lower:
        return "proxy_failed"
    if "tls" in lower:
        return "tls_failed"
    if "connect" in lower or "connection refused" in lower:
        return "connect_failed"
    if exit_code == 4:
        return "load_failed"
    if exit_code == 2:
        return "usage_error"
    return "render_failed"


def _parse_envelope(url: str, raw: dict[str, Any], backend: str) -> RenderResult:
    if "error" in raw and not raw.get("data"):
        err_val = raw["error"]
        if isinstance(err_val, dict):
            msg = redact_proxy(str(err_val.get("message") or err_val))
            code = str(err_val.get("code") or "render_failed")
        else:
            msg = redact_proxy(str(err_val))
            code = _classify_error(6, msg, raw)
        return RenderResult(
            ok=False,
            url=url,
            status=int(raw.get("status") or 0),
            backend=backend,
            error_code=code,
            error=msg,
            exit_code=6,
        )

    data = raw.get("data")
    if not isinstance(data, dict):
        data = {k: v for k, v in raw.items() if k in ("markdown", "html", "text", "screenshot", "data")}

    notes_raw = raw.get("notes")
    notes = [redact_proxy(str(n)) for n in notes_raw] if isinstance(notes_raw, list) else []

    return RenderResult(
        ok=True,
        url=str(raw.get("url") or url),
        status=int(raw.get("status") or 0),
        title=str(raw.get("title") or ""),
        data=data,
        notes=notes,
        bb_timings_ms=convert_timings_to_ms(raw.get("timings")),
        backend=backend,
        exit_code=0,
    )


def render_via_cli(req: RenderRequest, binary: Path | None = None) -> RenderResult:
    """Execute a single render using the Blood Browser CLI binary with safe proxy passing."""
    bin_path = binary or resolve_binary()
    if bin_path is None:
        return RenderResult(
            ok=False,
            url=req.url,
            backend="cli",
            error_code="binary_not_found",
            error="Blood Browser binary not found (set BLOOD_BROWSER_BIN or install ~/workspace/tools/blood-browser/bin/blood-browser).",
            exit_code=3,
        )

    cmd: list[str] = [
        str(bin_path),
        "render",
        "--outputs",
        ",".join(req.outputs),
        "--wait-until",
        req.wait_until,
        "--timeout",
        str(req.timeout_ms),
        "--json",
        "--timings",
    ]
    if req.settle_ms > 0:
        cmd.extend(["--settle-ms", str(req.settle_ms)])
    if req.no_js:
        cmd.append("--no-js")
    for b in req.block:
        cmd.extend(["--block", b])
    if req.viewport:
        cmd.extend(["--viewport", f"{req.viewport[0]}x{req.viewport[1]}"])
    if req.main_only:
        cmd.append("--main-only")
    if req.selector:
        cmd.extend(["--selector", req.selector])
    if req.html is not None:
        cmd.extend(["--html", req.html])
    if req.proxy:
        cmd.extend(["--proxy", req.proxy])
    if req.no_proxy:
        cmd.extend(["--no-proxy", ",".join(req.no_proxy)])
    cmd.append(req.url)

    env = os.environ.copy()
    env["BLOOD_BROWSER_NO_UPDATE_NOTIFIER"] = "1"

    subprocess_timeout = max(5.0, (req.timeout_ms / 1000.0) + 10.0)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=subprocess_timeout,
        )
    except subprocess.TimeoutExpired:
        return RenderResult(
            ok=False,
            url=req.url,
            backend="cli",
            error_code="timeout",
            error=f"CLI render timed out after {subprocess_timeout:.1f}s",
            exit_code=5,
        )
    except OSError as exc:
        return RenderResult(
            ok=False,
            url=req.url,
            backend="cli",
            error_code="exec_failed",
            error=redact_proxy(str(exc)),
            exit_code=3,
        )

    stdout = proc.stdout.strip()
    stderr = redact_proxy(proc.stderr.strip())
    parsed: dict[str, Any] | None = None
    if stdout:
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            parsed = None

    if proc.returncode != 0:
        err_msg = stderr or (json.dumps(parsed) if parsed else f"blood-browser exited with code {proc.returncode}")
        return RenderResult(
            ok=False,
            url=req.url,
            status=int(parsed.get("status") or 0) if isinstance(parsed, dict) else 0,
            backend="cli",
            error_code=_classify_error(proc.returncode, err_msg, parsed),
            error=redact_proxy(err_msg),
            exit_code=proc.returncode,
        )

    if not isinstance(parsed, dict):
        return RenderResult(
            ok=False,
            url=req.url,
            backend="cli",
            error_code="invalid_json",
            error=f"Unexpected non-JSON stdout from blood-browser: {redact_proxy(stdout[:200])}",
            exit_code=6,
        )

    return _parse_envelope(req.url, parsed, backend="cli")


def _find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _probe_ready(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with _NO_PROXY_OPENER.open(f"http://{host}:{port}/ready", timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


class ServePool:
    """Manages an ephemeral or persistent `blood-browser serve --warm-workers` pool."""

    def __init__(
        self,
        *,
        binary: Path | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        workers: int = 4,
        attach_existing: bool = False,
    ) -> None:
        self.binary = binary or resolve_binary()
        self.host = host
        self.port = port
        self.workers = max(1, min(16, workers))
        self.attach_existing = attach_existing
        self._proc: subprocess.Popen[bytes] | None = None
        self._owned = False
        self._atexit_registered = False

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self, ready_timeout: float = 5.0) -> None:
        if self.attach_existing and self.port > 0 and _probe_ready(self.host, self.port):
            self._owned = False
            return

        if self.binary is None:
            raise RuntimeError("Blood Browser binary not found.")

        if self.port <= 0:
            self.port = _find_free_port(self.host)

        cmd = [
            str(self.binary),
            "serve",
            "--host",
            self.host,
            "--port",
            str(self.port),
            "--warm-workers",
            "-j",
            str(self.workers),
        ]
        env = os.environ.copy()
        env["BLOOD_BROWSER_NO_UPDATE_NOTIFIER"] = "1"
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
        )
        self._owned = True
        atexit.register(self.stop)
        self._atexit_registered = True

        deadline = time.monotonic() + ready_timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                err = ""
                if self._proc.stderr is not None:
                    err = redact_proxy(self._proc.stderr.read().decode("utf-8", errors="replace").strip())
                self.stop()
                raise RuntimeError(f"blood-browser serve exited early: {err}")
            if _probe_ready(self.host, self.port, timeout=0.25):
                return
            time.sleep(0.02)

        self.stop()
        raise RuntimeError(f"blood-browser serve did not become ready on {self.base_url} within {ready_timeout}s")

    def stop(self) -> None:
        if self._atexit_registered:
            atexit.unregister(self.stop)
            self._atexit_registered = False
        if not self._owned or self._proc is None:
            return
        proc = self._proc
        self._proc = None
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        if proc.stderr is not None:
            try:
                proc.stderr.close()
            except Exception:
                pass

    def __enter__(self) -> ServePool:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def render(self, req: RenderRequest) -> RenderResult:
        payload: dict[str, Any] = {
            "url": req.url,
            "outputs": list(req.outputs),
            "json": True,
            "timings": True,
            "wait_until": req.wait_until,
            "timeout_ms": req.timeout_ms,
            "javascript": not req.no_js,
        }
        if req.settle_ms > 0:
            payload["settle_ms"] = req.settle_ms
        if req.html is not None:
            payload["html"] = req.html
        if req.block:
            payload["block"] = list(req.block)
        if req.viewport:
            payload["width"] = req.viewport[0]
            payload["height"] = req.viewport[1]
        if req.main_only:
            payload["main_only"] = True
        if req.selector:
            payload["selector"] = req.selector
        if req.session:
            payload["session"] = req.session
        if req.proxy:
            payload["proxy"] = req.proxy
        if req.no_proxy:
            payload["no_proxy"] = list(req.no_proxy)

        body = json.dumps(payload).encode("utf-8")
        http_req = urllib.request.Request(
            f"{self.base_url}/v1/render",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        http_timeout = max(5.0, (req.timeout_ms / 1000.0) + 10.0)
        try:
            with _NO_PROXY_OPENER.open(http_req, timeout=http_timeout) as resp:
                raw_text = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(raw_text)
                return _parse_envelope(req.url, parsed, backend="serve")
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            parsed_err = None
            try:
                parsed_err = json.loads(err_body)
            except Exception:
                pass
            msg = redact_proxy(err_body or str(exc))
            code = _classify_error(5 if exc.code == 504 else 4, msg, parsed_err)
            if exc.code in (502, 503, 504):
                code = f"http_{exc.code}"
            return RenderResult(
                ok=False,
                url=req.url,
                status=exc.code,
                backend="serve",
                error_code=code,
                error=msg,
                exit_code=5 if exc.code == 504 else 4,
            )
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            msg = redact_proxy(str(exc))
            return RenderResult(
                ok=False,
                url=req.url,
                backend="serve",
                error_code=_classify_error(4, msg),
                error=msg,
                exit_code=4,
            )

    @staticmethod
    def daemon_status(state_path: Path | None = None) -> dict[str, Any]:
        path = state_path or default_pool_state_path()
        if not path.is_file():
            return {"running": False, "state_path": str(path)}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"running": False, "state_path": str(path)}
        pid = int(data.get("pid") or 0)
        host = str(data.get("host") or "127.0.0.1")
        port = int(data.get("port") or 0)
        alive = _pid_alive(pid) and port > 0 and _probe_ready(host, port, timeout=0.5)
        if not alive:
            return {"running": False, "stale_pid": pid, "host": host, "port": port, "state_path": str(path)}
        return {
            "running": True,
            "pid": pid,
            "host": host,
            "port": port,
            "workers": data.get("workers"),
            "started_at": data.get("started_at"),
            "state_path": str(path),
        }

    @staticmethod
    def start_daemon(
        *,
        binary: Path | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        workers: int = 4,
        state_path: Path | None = None,
    ) -> dict[str, Any]:
        path = state_path or default_pool_state_path()
        current = ServePool.daemon_status(path)
        if current.get("running"):
            return current

        bin_path = binary or resolve_binary()
        if bin_path is None:
            raise RuntimeError("Blood Browser binary not found.")

        listen_port = port if port > 0 else _find_free_port(host)
        cmd = [
            str(bin_path),
            "serve",
            "--host",
            host,
            "--port",
            str(listen_port),
            "--warm-workers",
            "-j",
            str(max(1, min(16, workers))),
        ]
        env = os.environ.copy()
        env["BLOOD_BROWSER_NO_UPDATE_NOTIFIER"] = "1"
        devnull_fd = os.open(os.devnull, os.O_RDWR)
        try:
            pid = os.posix_spawn(
                str(bin_path),
                cmd,
                env,
                file_actions=[
                    (os.POSIX_SPAWN_DUP2, devnull_fd, 0),
                    (os.POSIX_SPAWN_DUP2, devnull_fd, 1),
                    (os.POSIX_SPAWN_DUP2, devnull_fd, 2),
                ],
                setsid=True,
            )
        finally:
            os.close(devnull_fd)

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                raise RuntimeError("blood-browser serve daemon exited early")
            if _probe_ready(host, listen_port, timeout=0.25):
                break
            time.sleep(0.02)
        else:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            raise RuntimeError(f"blood-browser serve daemon failed to become ready on {host}:{listen_port}")

        state = {
            "pid": pid,
            "host": host,
            "port": listen_port,
            "workers": workers,
            "started_at": time.time(),
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, indent=2), encoding="utf-8")
        return {"running": True, **state, "state_path": str(path)}

    @staticmethod
    def stop_daemon(state_path: Path | None = None) -> dict[str, Any]:
        path = state_path or default_pool_state_path()
        if not path.is_file():
            return {"stopped": False, "reason": "not_running", "state_path": str(path)}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            path.unlink(missing_ok=True)
            return {"stopped": False, "reason": "invalid_state", "state_path": str(path)}

        pid = int(data.get("pid") or 0)
        stopped = False
        if _pid_alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
                for _ in range(25):
                    try:
                        waited_pid, _ = os.waitpid(pid, os.WNOHANG)
                        if waited_pid == pid:
                            break
                    except ChildProcessError:
                        pass
                    if not _pid_alive(pid):
                        break
                    time.sleep(0.05)
                if _pid_alive(pid):
                    os.kill(pid, signal.SIGKILL)
                    try:
                        os.waitpid(pid, 0)
                    except ChildProcessError:
                        pass
                stopped = True
            except OSError:
                stopped = False
        path.unlink(missing_ok=True)
        return {"stopped": stopped, "pid": pid, "state_path": str(path)}
