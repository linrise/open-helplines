# SPDX-License-Identifier: Apache-2.0
"""Egress guard.

Requirement (not an assumption): while the app runs, nothing leaves the machine.
Enforcement is layered, and this module is layer 1 — in-process:

* every outbound socket connect/sendto is checked, non-loopback is refused;
* name resolution of anything but a loopback literal is refused;
* the only HTTP client in the package lives here and its allowlist is empty by
  default, so a call raises before any socket is created.

Layers 2 and 3 (sandbox-exec profile, firewall anchor for a dedicated user) are
deployment concerns documented in the README; the tests here fix layer 1.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .errors import Codes, TriageError

_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain"})
_LOCK = threading.RLock()
_INSTALLED: _Guard | None = None


def _is_loopback_host(host: str) -> bool:
    text = host.strip().strip("[]").lower()
    if text in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class EgressPolicy:
    http_allowlist: tuple[str, ...] = ()
    loopback_allowed: bool = True
    allow_loopback_ports: tuple[int, ...] = ()
    probe_hosts: tuple[str, ...] = ()
    probe_port: int = 443
    probe_dns: str = ""

    @classmethod
    def from_settings(cls, settings) -> EgressPolicy:
        egress = settings.egress
        return cls(
            http_allowlist=tuple(egress.http_allowlist),
            loopback_allowed=egress.loopback_allowed,
            allow_loopback_ports=tuple(egress.allow_loopback_ports),
            probe_hosts=tuple(egress.probe_hosts),
            probe_port=egress.probe_port,
            probe_dns=egress.probe_dns,
        )

    def check(self, host: str, port: int | None = None) -> None:
        """Raise ``E_EGRESS_BLOCKED`` unless this destination is allowed."""
        if host in self.http_allowlist:
            return
        if _is_loopback_host(host) and self.loopback_allowed:
            if not self.allow_loopback_ports:
                return
            if port is not None and int(port) in self.allow_loopback_ports:
                return
            raise TriageError(Codes.EGRESS_BLOCKED, detail={"reason": "loopback-port"})
        raise TriageError(Codes.EGRESS_BLOCKED, detail={"reason": "non-loopback"})

    def allows_url(self, url: str) -> bool:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"https", "http"}:
            return False
        host = parsed.hostname or ""
        if host not in self.http_allowlist:
            return False
        try:
            self.check(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        except TriageError:
            return False
        return True


class _Guard:
    def __init__(self, policy: EgressPolicy) -> None:
        self.policy = policy
        self._originals: dict[str, Any] = {}
        self._connected = False

    # -- socket wrappers -------------------------------------------------- #
    def _check_sockaddr(self, address: Any) -> None:
        if isinstance(address, tuple) and address:
            host = str(address[0])
            port = address[1] if len(address) > 1 else None
            self.policy.check(host, port if isinstance(port, int) else None)
        elif isinstance(address, str):
            self.policy.check(address, None)
        else:  # pragma: no cover - unusual sockaddr type
            raise TriageError(Codes.EGRESS_BLOCKED, detail={"reason": "sockaddr"})

    def install(self) -> None:
        originals = {
            "connect": socket.socket.connect,
            "connect_ex": socket.socket.connect_ex,
            "sendto": socket.socket.sendto,
            "getaddrinfo": socket.getaddrinfo,
            "gethostbyname": socket.gethostbyname,
            "gethostbyaddr": socket.gethostbyaddr,
            "create_connection": socket.create_connection,
        }
        self._originals = originals
        guard = self
        connect = originals["connect"]
        connect_ex = originals["connect_ex"]
        sendto = originals["sendto"]
        getaddrinfo = originals["getaddrinfo"]
        gethostbyname = originals["gethostbyname"]
        gethostbyaddr = originals["gethostbyaddr"]
        create_connection = originals["create_connection"]

        def guarded_connect(sock, address):  # type: ignore[no-untyped-def]
            guard._check_sockaddr(address)
            return connect(sock, address)

        def guarded_connect_ex(sock, address):  # type: ignore[no-untyped-def]
            guard._check_sockaddr(address)
            return connect_ex(sock, address)

        def guarded_sendto(sock, data, *args):  # type: ignore[no-untyped-def]
            if args:
                guard._check_sockaddr(args[-1])
            return sendto(sock, data, *args)

        def guarded_getaddrinfo(host, port, *args, **kwargs):  # type: ignore[no-untyped-def]
            name = host.decode() if isinstance(host, bytes) else str(host)
            guard.policy.check(name, port if isinstance(port, int) else None)
            return getaddrinfo(host, port, *args, **kwargs)

        def guarded_gethostbyname(host):  # type: ignore[no-untyped-def]
            guard.policy.check(str(host), None)
            return gethostbyname(host)

        def guarded_gethostbyaddr(host):  # type: ignore[no-untyped-def]
            guard.policy.check(str(host), None)
            return gethostbyaddr(host)

        def guarded_create_connection(address, *args, **kwargs):  # type: ignore[no-untyped-def]
            guard._check_sockaddr(address)
            return create_connection(address, *args, **kwargs)

        socket.socket.connect = guarded_connect  # type: ignore[method-assign]
        socket.socket.connect_ex = guarded_connect_ex  # type: ignore[method-assign]
        socket.socket.sendto = guarded_sendto  # type: ignore[method-assign]
        socket.getaddrinfo = guarded_getaddrinfo  # type: ignore[assignment]
        socket.gethostbyname = guarded_gethostbyname  # type: ignore[assignment]
        socket.gethostbyaddr = guarded_gethostbyaddr  # type: ignore[assignment]
        socket.create_connection = guarded_create_connection  # type: ignore[assignment]
        self._connected = True

    def uninstall(self) -> None:
        if not self._originals:
            return
        socket.socket.connect = self._originals["connect"]  # type: ignore[method-assign]
        socket.socket.connect_ex = self._originals["connect_ex"]  # type: ignore[method-assign]
        socket.socket.sendto = self._originals["sendto"]  # type: ignore[method-assign]
        socket.getaddrinfo = self._originals["getaddrinfo"]  # type: ignore[assignment]
        socket.gethostbyname = self._originals["gethostbyname"]  # type: ignore[assignment]
        socket.gethostbyaddr = self._originals["gethostbyaddr"]  # type: ignore[assignment]
        socket.create_connection = self._originals["create_connection"]  # type: ignore[assignment]
        self._originals = {}
        self._connected = False

    @property
    def installed(self) -> bool:
        return self._connected


def install_egress_guard(policy: EgressPolicy) -> _Guard:
    global _INSTALLED
    with _LOCK:
        if _INSTALLED is not None and _INSTALLED.installed:
            if _INSTALLED.policy == policy:
                return _INSTALLED
            raise TriageError(Codes.EGRESS_BLOCKED, detail={"reason": "guard-conflict"})
        guard = _Guard(policy)
        guard.install()
        _INSTALLED = guard
        return guard


def uninstall_egress_guard() -> None:
    global _INSTALLED
    with _LOCK:
        if _INSTALLED is not None:
            _INSTALLED.uninstall()
            _INSTALLED = None


def current_guard() -> _Guard | None:
    return _INSTALLED


def guarded_get(url: str, policy: EgressPolicy, *, timeout: float = 5.0) -> bytes:
    """The package's only HTTP client. Refuses unless the allowlist names the host."""
    if not policy.http_allowlist:
        raise TriageError(Codes.EGRESS_BLOCKED, detail={"reason": "empty-allowlist"})
    if not policy.allows_url(url):
        raise TriageError(Codes.EGRESS_BLOCKED, detail={"reason": "not-allowlisted"})
    with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 - allowlisted only
        return bytes(response.read())


@dataclass
class ProbeResult:
    vector: str
    blocked: bool
    code: str = ""


@dataclass
class SelfCheck:
    results: list[ProbeResult] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(1 for item in self.results if item.blocked)

    @property
    def blocked(self) -> bool:
        return self.total > 0 and self.passed == self.total

    def as_dict(self) -> dict[str, Any]:
        return {
            "blocked": self.blocked,
            "passed": self.passed,
            "total": self.total,
            "vectors": [
                {"vector": r.vector, "blocked": r.blocked, "code": r.code}
                for r in self.results
            ],
        }

    def label_ko(self) -> str:
        state = "차단됨" if self.blocked else "차단 실패"
        return f"외부 전송: {state}(검증 {self.passed}/{self.total})"


def _probe(name: str, func) -> ProbeResult:  # type: ignore[no-untyped-def]
    try:
        func()
    except TriageError as exc:
        return ProbeResult(vector=name, blocked=True, code=exc.code)
    except OSError:
        return ProbeResult(vector=name, blocked=False, code="OS_ERROR")
    return ProbeResult(vector=name, blocked=False, code="CONNECTED")


def egress_selfcheck(policy: EgressPolicy) -> SelfCheck:
    """Try three ways out and report how many were refused.

    The probes genuinely attempt the operation; with the guard installed each
    one raises ``E_EGRESS_BLOCKED`` before a packet is sent. A probe that
    reports ``blocked=False`` means the guard failed.
    """
    check = SelfCheck()
    hosts: Iterable[str] = policy.probe_hosts or ("nil",)

    def raw_socket() -> None:
        for host in hosts:
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.5)
                sock.connect((host, policy.probe_port))

    def dns() -> None:
        socket.getaddrinfo(policy.probe_dns or "invalid", policy.probe_port)

    def http_client() -> None:
        guarded_get(f"https://{policy.probe_dns or 'invalid'}/", policy, timeout=1.0)

    check.results.append(_probe("socket.connect", raw_socket))
    check.results.append(_probe("dns.resolve", dns))
    check.results.append(_probe("http.client", http_client))
    return check


def egress_blocked_label_ko(policy: EgressPolicy) -> str:
    """One-line status shown at startup: e.g. "외부 전송: 차단됨(검증 3/3)"."""
    return egress_selfcheck(policy).label_ko()
