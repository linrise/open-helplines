# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import socket

import pytest

from open_helplines_triage.errors import Codes, TriageError
from open_helplines_triage.netguard import (
    EgressPolicy,
    egress_selfcheck,
    guarded_get,
    install_egress_guard,
    uninstall_egress_guard,
)


@pytest.fixture
def guard(settings):
    policy = EgressPolicy.from_settings(settings)
    install_egress_guard(policy)
    yield policy
    uninstall_egress_guard()


def test_non_loopback_connect_is_refused(guard: EgressPolicy):
    with pytest.raises(TriageError) as info:
        socket.create_connection(("1.1.1.1", 443), timeout=1)
    assert info.value.code == Codes.EGRESS_BLOCKED
    assert info.value.detail["reason"] == "non-loopback"


def test_public_name_resolution_is_refused(guard: EgressPolicy):
    with pytest.raises(TriageError) as info:
        socket.getaddrinfo("example.com", 443)
    assert info.value.code == Codes.EGRESS_BLOCKED


def test_http_client_has_no_allowlist(guard: EgressPolicy):
    with pytest.raises(TriageError) as info:
        guarded_get("https://example.com/", guard)
    assert info.value.detail["reason"] == "empty-allowlist"


def test_loopback_is_allowed_and_still_works(guard: EgressPolicy):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    host, port = listener.getsockname()
    try:
        client = socket.create_connection((host, port), timeout=2)
        client.close()
    finally:
        listener.close()


def test_selfcheck_reports_three_of_three(guard: EgressPolicy):
    check = egress_selfcheck(guard)
    assert check.total == 3
    assert check.passed == 3
    assert check.blocked is True
    assert check.label_ko() == "외부 전송: 차단됨(검증 3/3)"


def test_guard_removal_restores_the_socket(guard: EgressPolicy):
    uninstall_egress_guard()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    try:
        socket.create_connection(listener.getsockname(), timeout=2).close()
    finally:
        listener.close()


def test_allowlist_is_exact_host():
    policy = EgressPolicy(http_allowlist=("api.example.org",))
    assert policy.allows_url("https://api.example.org/x") is True
    assert policy.allows_url("https://evil.example.org/x") is False
    assert policy.allows_url("file:///etc/passwd") is False


def test_loopback_port_allowlist_is_enforced(settings):
    policy = EgressPolicy(loopback_allowed=True, allow_loopback_ports=(9000,))
    policy.check("127.0.0.1", 9000)
    with pytest.raises(TriageError):
        policy.check("127.0.0.1", 9001)


def test_guard_conflict_is_refused(settings):
    policy = EgressPolicy.from_settings(settings)
    install_egress_guard(policy)
    try:
        with pytest.raises(TriageError) as info:
            install_egress_guard(EgressPolicy(http_allowlist=("x.test",)))
        assert info.value.detail["reason"] == "guard-conflict"
    finally:
        uninstall_egress_guard()
