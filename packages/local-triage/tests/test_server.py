# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import http.client
import json
from typing import Any

import pytest

from open_helplines_triage.app import AppContext, build_context
from open_helplines_triage.errors import Codes, TriageError
from open_helplines_triage.server import TriageServer, _Server


@pytest.fixture
def context(settings, kek, monkeypatch) -> AppContext:
    # Loopback must stay reachable while the server runs.
    from open_helplines_triage.netguard import (
        EgressPolicy,
        install_egress_guard,
        uninstall_egress_guard,
    )

    install_egress_guard(EgressPolicy.from_settings(settings))
    ctx = build_context(settings, kek=kek)
    yield ctx
    ctx.store.close()
    uninstall_egress_guard()


@pytest.fixture
def server(context: AppContext):
    instance = TriageServer(context)
    instance.start()
    yield instance
    instance.stop()


def request(
    server: TriageServer,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    token: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    host, port = server.bind
    connection = http.client.HTTPConnection(host, port, timeout=5)
    payload = json.dumps(body).encode() if body is not None else None
    prepared = {"Host": f"{host}:{port}"}
    if token is not None:
        prepared["X-Triage-Token"] = token
    if payload is not None:
        prepared["Content-Type"] = "application/json"
        prepared["Content-Length"] = str(len(payload))
    prepared.update(headers or {})
    connection.request(method, path, body=payload, headers=prepared)
    response = connection.getresponse()
    raw = response.read()
    connection.close()
    return response.status, json.loads(raw) if raw else {}


def test_binds_loopback_only(server: TriageServer):
    host, port = server.bind
    assert host == "127.0.0.1"
    assert port > 0


def test_health_and_safety_need_no_token(server: TriageServer, context: AppContext):
    status, payload = request(server, "GET", "/api/v1/health")
    assert status == 200
    assert payload["bind"].startswith("127.0.0.1:")
    assert payload["egress"]["blocked"] is True
    assert payload["lan"] is False

    status, payload = request(server, "GET", "/api/v1/safety")
    assert status == 200
    numbers = [entry["number"] for entry in payload["banner"]]
    assert numbers == ["109", "119", "112"]
    assert payload["banner"][0]["operators"] == ["보건복지부", "한국생명존중희망재단"]


def test_bad_host_header_is_refused(server: TriageServer):
    status, payload = request(server, "GET", "/api/v1/health", headers={"Host": "evil.example:1"})
    assert status == 400
    assert payload["code"] == Codes.BAD_HOST


def test_cross_site_origin_is_refused(server: TriageServer):
    status, payload = request(
        server, "POST", "/api/v1/cases", body={"text": "x"}, token="whatever",
        headers={"Origin": "http://evil.example"},
    )
    assert status == 403
    assert payload["code"] == Codes.FORBIDDEN_ORIGIN


def test_cross_site_fetch_metadata_is_refused(server: TriageServer):
    status, payload = request(
        server, "GET", "/api/v1/cases", token=None,
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert status == 403


def test_missing_token_is_unauthorized(server: TriageServer):
    status, payload = request(server, "POST", "/api/v1/cases", body={"text": "x"})
    assert status == 401
    assert payload["code"] == Codes.UNAUTHORIZED


def test_wrong_token_is_unauthorized(server: TriageServer):
    status, _ = request(server, "POST", "/api/v1/cases", body={"text": "x"}, token="nope")
    assert status == 401


def test_get_cannot_create_cases(server: TriageServer, context: AppContext):
    status, payload = request(server, "GET", "/api/v1/cases", token=context.token)
    assert status == 405
    assert payload["code"] == Codes.METHOD_NOT_ALLOWED


def test_delete_verb_is_refused(server: TriageServer, context: AppContext):
    status, _ = request(server, "DELETE", "/api/v1/cases/x", token=context.token)
    assert status == 405


def test_create_read_and_shred(server: TriageServer, context: AppContext):
    status, payload = request(
        server,
        "POST",
        "/api/v1/cases",
        body={"text": "상담 내용", "channel": "phone", "operator": "A123"},
        token=context.token,
    )
    assert status == 201
    case_ref = payload["case_ref"]

    status, record = request(server, "GET", f"/api/v1/cases/{case_ref}", token=context.token)
    assert status == 200
    assert record["text"] == "상담 내용"
    assert record["operator"] == "A123"

    status, payload = request(
        server, "POST", f"/api/v1/cases/{case_ref}/shred", token=context.token
    )
    assert status == 200 and payload["shredded"] is True

    status, _ = request(server, "GET", f"/api/v1/cases/{case_ref}", token=context.token)
    assert status == 404


def test_body_limit_and_content_type(server: TriageServer, context: AppContext):
    status, payload = request(
        server,
        "POST",
        "/api/v1/cases",
        body={"text": "x" * 300000},
        token=context.token,
    )
    assert status == 413
    assert payload["code"] == Codes.BODY_TOO_LARGE

    status, payload = request(
        server,
        "POST",
        "/api/v1/cases",
        body={"text": "x"},
        token=context.token,
        headers={"Content-Type": "text/plain"},
    )
    assert status == 415


def test_unknown_route_is_404(server: TriageServer, context: AppContext):
    status, payload = request(server, "GET", "/api/v1/nope", token=context.token)
    assert status == 404


def test_wildcard_bind_is_refused_by_verify_bind(context: AppContext):
    fake = object.__new__(_Server)
    fake.server_address = ("0.0.0.0", 1234)  # type: ignore[attr-defined]
    fake.app = context  # type: ignore[attr-defined]
    with pytest.raises(TriageError) as info:
        _Server.verify_bind(fake)
    assert info.value.code == Codes.BIND_UNSAFE


def test_lan_mode_refuses_wildcard_bind(context: AppContext):
    fake = object.__new__(_Server)
    fake.server_address = ("::", 1234)  # type: ignore[attr-defined]
    fake.app = context  # type: ignore[attr-defined]
    with pytest.raises(TriageError) as info:
        _Server.verify_bind(fake)
    assert info.value.detail["reason"] == "wildcard"


def test_lan_mode_does_not_open_a_plaintext_listener(kek, tmp_path):
    from conftest import write_config

    from open_helplines_triage.app import build_context
    from open_helplines_triage.config import load_settings

    config_path = write_config(
        tmp_path, lan={"enabled": True, "bind_host": "192.0.2.10"}
    )
    lan_settings = load_settings(config_path, environ={})
    context = build_context(lan_settings, kek=kek)
    try:
        with pytest.raises(TriageError) as info:
            TriageServer(context).start()
        assert info.value.code == Codes.LAN_DISABLED
    finally:
        context.store.close()
