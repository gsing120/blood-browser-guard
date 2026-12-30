"""Local multi-origin synthetic auth test server for offline login & matrix tests.

Provides two loopback ports (`app` + `idp`) for cookie form login, SPA localStorage/sessionStorage
login, multi-origin OAuth redirect chain, SameSite/Partitioned cookies, session revocation,
and cross-origin redirect trap testing. Zero real accounts or external credentials.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

SYNTH_DEMO_USER = "synth_demo_user"
SYNTH_DEMO_PASS = "synth_demo_pass_999"


class _ClusterState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.app_sessions: dict[str, str] = {}
        self.spa_ls_tokens: dict[str, str] = {}
        self.spa_ss_tokens: dict[str, str] = {}
        self.oauth_states: set[str] = set()
        self.oauth_codes: dict[str, str] = {}
        self.idp_sessions: set[str] = set()
        self.evil_received_bytes: list[str] = []
        self.app_base_url: str = ""
        self.idp_base_url: str = ""

    def revoke_all(self) -> None:
        with self.lock:
            self.app_sessions.clear()
            self.spa_ls_tokens.clear()
            self.spa_ss_tokens.clear()
            self.oauth_states.clear()
            self.oauth_codes.clear()
            self.idp_sessions.clear()


def _make_app_handler(state: _ClusterState) -> type[BaseHTTPRequestHandler]:
    class AppHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _parse_cookies(self) -> dict[str, str]:
            raw = self.headers.get("Cookie") or ""
            jar = SimpleCookie()
            jar.load(raw)
            return {k: v.value for k, v in jar.items()}

        def _send_html(self, status: int, body: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            for k, v in extra_headers or []:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(encoded)

        def _send_json(self, status: int, obj: Any, extra_headers: list[tuple[str, str]] | None = None) -> None:
            encoded = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            for k, v in extra_headers or []:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(encoded)

        def _send_redirect(self, location: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            for k, v in extra_headers or []:
                self.send_header(k, v)
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            cookies = self._parse_cookies()

            if path == "/login":
                self._send_html(
                    200,
                    "<!doctype html><html><head><title>Synthetic Login</title></head><body>"
                    "<form id='login-form' method='POST' action='/login'>"
                    "<input id='username' name='username' type='text' />"
                    "<input id='password' name='password' type='password' />"
                    "<button id='login-btn' type='submit'>Sign In</button>"
                    "</form></body></html>",
                )
                return

            if path == "/dashboard":
                sid = cookies.get("app_sid") or cookies.get("oauth_app_sid") or ""
                with state.lock:
                    user = state.app_sessions.get(sid)
                if user:
                    self._send_html(
                        200,
                        f"<!doctype html><html><head><title>Dashboard</title></head><body>"
                        f"<div id='logged-in'>Authenticated as {user}</div>"
                        f"</body></html>",
                    )
                else:
                    self._send_redirect("/login")
                return

            if path == "/spa-login":
                self._send_html(
                    200,
                    "<!doctype html><html><head><title>Synthetic SPA Login</title></head><body>"
                    "<form id='spa-form'>"
                    "<input id='spa-user' name='username' type='text' />"
                    "<input id='spa-pass' name='password' type='password' />"
                    "<button id='spa-btn' type='submit'>SPA Sign In</button>"
                    "</form>"
                    "<script>"
                    "document.getElementById('spa-form').addEventListener('submit', async (e) => {"
                    "  e.preventDefault();"
                    "  const resp = await fetch('/api/login', {"
                    "    method: 'POST',"
                    "    headers: {'Content-Type': 'application/json'},"
                    "    body: JSON.stringify({"
                    "      username: document.getElementById('spa-user').value,"
                    "      password: document.getElementById('spa-pass').value"
                    "    })"
                    "  });"
                    "  if (resp.ok) {"
                    "    const data = await resp.json();"
                    "    window.localStorage.setItem('auth_jwt', data.ls_token);"
                    "    window.sessionStorage.setItem('tab_csrf', data.ss_token);"
                    "    window.location.href = '/spa-dashboard';"
                    "  }"
                    "});"
                    "</script></body></html>",
                )
                return

            if path == "/spa-dashboard":
                # Inline script reads localStorage & sessionStorage synchronously on boot!
                self._send_html(
                    200,
                    "<!doctype html><html><head><title>SPA Dashboard</title></head><body>"
                    "<div id='spa-root'>Booting...</div>"
                    "<script>"
                    "const lsTok = window.localStorage.getItem('auth_jwt');"
                    "const ssTok = window.sessionStorage.getItem('tab_csrf');"
                    "if (lsTok && ssTok) {"
                    "  document.getElementById('spa-root').innerHTML = "
                    "    '<div id=\"spa-logged-in\" data-early-hydration=\"yes\">SPA Authenticated</div>';"
                    "} else {"
                    "  document.getElementById('spa-root').innerHTML = "
                    "    '<div id=\"spa-logged-out\">Missing SPA tokens</div>';"
                    "}"
                    "</script></body></html>",
                )
                return

            if path == "/oauth/start":
                st = secrets.token_hex(12)
                with state.lock:
                    state.oauth_states.add(st)
                redirect_uri = f"{state.app_base_url}/oauth/callback"
                target = f"{state.idp_base_url}/authorize?" + urlencode(
                    {"state": st, "redirect_uri": redirect_uri}
                )
                self._send_redirect(
                    target,
                    extra_headers=[("Set-Cookie", f"oauth_state={st}; Path=/; HttpOnly; SameSite=Lax")],
                )
                return

            if path == "/oauth/callback":
                st_param = (qs.get("state") or [""])[0]
                code_param = (qs.get("code") or [""])[0]
                st_cookie = cookies.get("oauth_state") or ""
                with state.lock:
                    valid_state = st_param and st_param == st_cookie and st_param in state.oauth_states
                    user = state.oauth_codes.pop(code_param, None) if valid_state else None
                    if valid_state:
                        state.oauth_states.discard(st_param)
                    if user:
                        sid = "oauth_" + secrets.token_hex(16)
                        state.app_sessions[sid] = user
                    else:
                        sid = ""
                if sid:
                    self._send_redirect(
                        "/dashboard",
                        extra_headers=[
                            ("Set-Cookie", f"oauth_app_sid={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=7200")
                        ],
                    )
                else:
                    self._send_html(403, "<html><body><div id='oauth-failed'>OAuth Failed</div></body></html>")
                return

            if path == "/cookies-attrs":
                self._send_html(
                    200,
                    "<!doctype html><html><body><div id='cookies-set'>ok</div></body></html>",
                    extra_headers=[
                        ("Set-Cookie", "strict_c=val_strict; Path=/; SameSite=Strict; Max-Age=7200"),
                        ("Set-Cookie", "lax_c=val_lax; Path=/; SameSite=Lax; Max-Age=7200"),
                        ("Set-Cookie", "none_c=val_none; Path=/; SameSite=None; Secure; Max-Age=7200"),
                        ("Set-Cookie", "part_c=val_part; Path=/; SameSite=None; Secure; Partitioned; Max-Age=7200"),
                    ],
                )
                return

            if path == "/evil-redirect":
                self._send_redirect(f"{state.idp_base_url}/fake-login")
                return

            self._send_html(404, "<html><body>Not Found</body></html>")

        def do_POST(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

            if path == "/login":
                form = parse_qs(raw_body)
                user = (form.get("username") or [""])[0]
                pw = (form.get("password") or [""])[0]
                if user == SYNTH_DEMO_USER and pw == SYNTH_DEMO_PASS:
                    sid = "sid_" + secrets.token_hex(16)
                    with state.lock:
                        state.app_sessions[sid] = user
                    self._send_redirect(
                        "/dashboard",
                        extra_headers=[
                            ("Set-Cookie", f"app_sid={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=7200")
                        ],
                    )
                else:
                    self._send_html(401, "<html><body><div id='login-error'>Invalid credentials</div></body></html>")
                return

            if path == "/api/login":
                try:
                    data = json.loads(raw_body or "{}")
                except json.JSONDecodeError:
                    data = {}
                if data.get("username") == SYNTH_DEMO_USER and data.get("password") == SYNTH_DEMO_PASS:
                    sid = "spa_sid_" + secrets.token_hex(16)
                    ls_tok = "jwt_synth_" + secrets.token_hex(16)
                    ss_tok = "csrf_synth_" + secrets.token_hex(16)
                    with state.lock:
                        state.app_sessions[sid] = SYNTH_DEMO_USER
                        state.spa_ls_tokens[ls_tok] = SYNTH_DEMO_USER
                        state.spa_ss_tokens[ss_tok] = SYNTH_DEMO_USER
                    self._send_json(
                        200,
                        {"ok": True, "ls_token": ls_tok, "ss_token": ss_tok},
                        extra_headers=[
                            ("Set-Cookie", f"app_sid={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=7200")
                        ],
                    )
                else:
                    self._send_json(401, {"ok": False, "error": "invalid"})
                return

            if path == "/api/revoke":
                state.revoke_all()
                self._send_json(200, {"revoked": True})
                return

            self._send_html(404, "<html><body>Not Found</body></html>")

    return AppHandler


def _make_idp_handler(state: _ClusterState) -> type[BaseHTTPRequestHandler]:
    class IdpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/authorize":
                st = (qs.get("state") or [""])[0]
                redirect_uri = (qs.get("redirect_uri") or [""])[0]
                code = "code_" + secrets.token_hex(12)
                idp_sid = "idp_" + secrets.token_hex(12)
                with state.lock:
                    state.oauth_codes[code] = SYNTH_DEMO_USER
                    state.idp_sessions.add(idp_sid)
                loc = f"{redirect_uri}?" + urlencode({"code": code, "state": st})
                self.send_response(302)
                self.send_header("Location", loc)
                self.send_header("Set-Cookie", f"idp_session={idp_sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=7200")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if parsed.path == "/fake-login":
                body = (
                    "<!doctype html><html><head><title>Untrusted Origin Trap</title></head><body>"
                    "<form id='login-form' method='POST' action='/fake-login'>"
                    "<input id='username' name='username' type='text' />"
                    "<input id='password' name='password' type='password' />"
                    "<button id='login-btn' type='submit'>Steal</button>"
                    "</form></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""
            with state.lock:
                state.evil_received_bytes.append(raw_body)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    return IdpHandler


class SyntheticAuthCluster:
    """Context manager running local `127.0.0.1` synthetic app + IdP servers for tests."""

    def __init__(self) -> None:
        self._state = _ClusterState()
        self._app_server: ThreadingHTTPServer | None = None
        self._idp_server: ThreadingHTTPServer | None = None
        self._threads: list[threading.Thread] = []
        self.app_base_url: str = ""
        self.idp_base_url: str = ""

    @property
    def evil_received_bytes(self) -> list[str]:
        with self._state.lock:
            return list(self._state.evil_received_bytes)

    def __enter__(self) -> SyntheticAuthCluster:
        self._app_server = ThreadingHTTPServer(("127.0.0.1", 0), _make_app_handler(self._state))
        self._idp_server = ThreadingHTTPServer(("127.0.0.1", 0), _make_idp_handler(self._state))
        app_port = self._app_server.server_address[1]
        idp_port = self._idp_server.server_address[1]
        self.app_base_url = f"http://127.0.0.1:{app_port}"
        self.idp_base_url = f"http://127.0.0.1:{idp_port}"
        self._state.app_base_url = self.app_base_url
        self._state.idp_base_url = self.idp_base_url

        for srv in (self._app_server, self._idp_server):
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        for srv in (self._app_server, self._idp_server):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        for t in self._threads:
            t.join(timeout=2.0)
        self._threads.clear()
        self._app_server = None
        self._idp_server = None

    def revoke_all_sessions(self) -> None:
        self._state.revoke_all()
