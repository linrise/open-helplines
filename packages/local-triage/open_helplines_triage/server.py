# SPDX-License-Identifier: Apache-2.0
"""Loopback-only HTTP surface.

Defence in depth around a plain ``http.server``:

* binds only the configured loopback address, then re-reads the real socket
  address and refuses to serve if it is not loopback;
* rejects a ``Host`` header that is not one of the configured names (DNS
  rebinding);
* requires a per-process random token in a custom header (a cross-site "simple
  request" cannot set it), and rejects any ``Origin`` / ``Sec-Fetch-Site`` that
  is not explicitly allowed;
* state changes are POST-only, and responses are ``no-store``.

Access logs go through the whitelist logger: method, route template and status
only, never a body, query string or header.
"""

from __future__ import annotations

import hmac
import json
import socketserver
import threading
import time
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .app import AppContext
from .errors import Codes, TriageError
from .logsafe import log_error, log_event

PUBLIC_PATHS = frozenset({"/api/v1/health", "/api/v1/safety"})
_STATUS = {
    Codes.BAD_HOST: 400,
    Codes.BAD_REQUEST: 400,
    Codes.UNAUTHORIZED: 401,
    Codes.FORBIDDEN_ORIGIN: 403,
    Codes.METHOD_NOT_ALLOWED: 405,
    Codes.NOT_FOUND: 404,
    Codes.CASE_NOT_FOUND: 404,
    Codes.BODY_TOO_LARGE: 413,
    Codes.UNSUPPORTED_MEDIA: 415,
    Codes.SCHEMA_INVALID: 422,
}


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, handler, app: AppContext) -> None:
        self.app = app
        super().__init__(address, handler)

    def server_bind(self) -> None:
        # Deliberately skip HTTPServer.server_bind: it calls socket.getfqdn(),
        # which is a name lookup we never want (and which the egress guard blocks).
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)

    def verify_bind(self) -> None:
        host = str(self.server_address[0])
        if host in {"0.0.0.0", "::", ""}:
            raise TriageError(Codes.BIND_UNSAFE, detail={"reason": "wildcard"})
        if self.app.settings.loopback_only and not (
            host.startswith("127.") or host == "::1"
        ):
            raise TriageError(Codes.BIND_UNSAFE, detail={"reason": "not-loopback"})


class _Handler(BaseHTTPRequestHandler):
    server_version = "open-helplines-triage"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> AppContext:
        return self.server.app  # type: ignore[attr-defined]

    # -- verbs ------------------------------------------------------------ #
    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    # -- request handling ------------------------------------------------- #
    def _dispatch(self, method: str) -> None:
        started = time.monotonic()
        status = 500
        try:
            status = self._route(method)
        except TriageError as exc:
            status = self._send_error(exc)
        except (BrokenPipeError, ConnectionResetError):  # pragma: no cover - client gone
            status = 499
        except Exception:
            status = self._send_error(TriageError(Codes.BAD_REQUEST))
        finally:
            self._access_log(method, status, time.monotonic() - started)

    def _route(self, method: str) -> int:
        path = urlsplit(self.path).path.rstrip("/") or "/"
        self._check_host()
        self._check_fetch_metadata()
        if path not in PUBLIC_PATHS:
            self._check_token()

        if path == "/api/v1/health":
            self._require(method, {"GET"})
            return self._send_json(200, self.app.health(bind=self._bind_label()))

        if path == "/api/v1/safety":
            self._require(method, {"GET"})
            return self._send_json(200, self.app.safety())

        if path == "/api/v1/cases":
            self._require(method, {"POST"})
            payload = self._read_json()
            case_ref = self.app.create_case(payload)
            return self._send_json(201, {"case_ref": case_ref})

        if path.startswith("/api/v1/cases/"):
            parts = path[len("/api/v1/cases/") ::].split("/")
            case_ref = parts[0]
            if not case_ref:
                raise TriageError(Codes.NOT_FOUND)
            if len(parts) == 1:
                self._require(method, {"GET"})
                return self._send_json(200, self.app.get_case(case_ref))
            if len(parts) == 2 and parts[1] == "shred":
                self._require(method, {"POST"})
                removed = self.app.shred_case(case_ref)
                return self._send_json(200, {"shredded": True, "fields": removed})
            raise TriageError(Codes.NOT_FOUND)

        raise TriageError(Codes.NOT_FOUND)

    # -- guards ----------------------------------------------------------- #
    def _bind_label(self) -> str:
        host, port = self.server.server_address[:2]
        return f"{host}:{port}"

    def _check_host(self) -> None:
        header = self.headers.get("Host", "").strip()
        if not header:
            raise TriageError(Codes.BAD_HOST, detail={"reason": "missing"})
        if header.startswith("["):
            hostname, _, remainder = header[1:].partition("]")
            port = remainder[1:] if remainder.startswith(":") else ""
        else:
            hostname, _, port = header.partition(":")
        allowed = self.app.settings.server.allowed_hosts
        if hostname not in allowed:
            raise TriageError(Codes.BAD_HOST, detail={"reason": "hostname"})
        if port:
            if not port.isdigit() or int(port) != int(self.server.server_address[1]):
                raise TriageError(Codes.BAD_HOST, detail={"reason": "port"})

    def _check_fetch_metadata(self) -> None:
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None and site not in {"none", "same-origin"}:
            raise TriageError(Codes.FORBIDDEN_ORIGIN, detail={"reason": "fetch-site"})
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.app.settings.server.allowed_origins:
            raise TriageError(Codes.FORBIDDEN_ORIGIN, detail={"reason": "origin"})

    def _check_token(self) -> None:
        provided = self.headers.get("X-Triage-Token", "")
        if not provided or not hmac.compare_digest(provided, self.app.token):
            raise TriageError(Codes.UNAUTHORIZED)

    @staticmethod
    def _require(method: str, allowed: set[str]) -> None:
        if method not in allowed:
            raise TriageError(Codes.METHOD_NOT_ALLOWED, detail={"method": method})

    # -- body ------------------------------------------------------------- #
    def _read_json(self) -> dict[str, Any]:
        content_type = self.headers.get("Content-Type", "")
        if not content_type.lower().startswith("application/json"):
            raise TriageError(Codes.UNSUPPORTED_MEDIA, detail={"type": "json"})
        raw_length = self.headers.get("Content-Length")
        if raw_length is None or not raw_length.isdigit():
            raise TriageError(Codes.BAD_REQUEST, detail={"field": "content-length"})
        length = int(raw_length)
        limit = self.app.settings.server.max_body_bytes
        if length > limit:
            raise TriageError(Codes.BODY_TOO_LARGE, detail={"limit": limit})
        body = self.rfile.read(length)
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TriageError(Codes.BAD_REQUEST, detail={"field": "json"}) from exc
        if not isinstance(payload, dict):
            raise TriageError(Codes.BAD_REQUEST, detail={"field": "body"})
        return payload

    # -- responses -------------------------------------------------------- #
    def _send_json(self, status: int, payload: Mapping[str, Any]) -> int:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        return status

    def _send_error(self, error: TriageError) -> int:
        return self._send_json(_STATUS.get(error.code, 500), error.to_dict())

    # -- logging ---------------------------------------------------------- #
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # replaced by the structured access log below

    def _access_log(self, method: str, status: int, duration: float) -> None:
        app = self.app
        if app.logger is None or not app.settings.server.access_log:
            return
        route = urlsplit(self.path).path
        if route.startswith("/api/v1/cases/"):
            route = "/api/v1/cases/{ref}"
        if status >= 500:
            log_error(
                app.logger,
                "http_request",
                Codes.INTERNAL,
                route=route,
                method=method,
                status=status,
                duration_ms=int(duration * 1000),
            )
        else:
            log_event(app.logger, "http_request", route=route, method=method,
                      status=status, duration_ms=int(duration * 1000))


class TriageServer:
    def __init__(self, app: AppContext) -> None:
        self.app = app
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> tuple[str, int]:
        settings = self.app.settings
        if settings.lan.enabled:
            # D2: the LAN transport is a documented contract only in this build.
            # Starting a plaintext LAN listener would be worse than not starting.
            raise TriageError(Codes.LAN_DISABLED, detail={"reason": "not-implemented"})
        address = (settings.server.host, settings.server.port)
        server = _Server(address, _Handler, self.app)
        try:
            server.verify_bind()
        except Exception:
            server.server_close()
            raise
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        host, port = server.server_address[:2]
        return str(host), int(port)

    @property
    def bind(self) -> tuple[str, int]:
        if self._server is None:
            raise TriageError(Codes.BIND_UNSAFE, detail={"reason": "not-started"})
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> TriageServer:
        self.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.stop()
