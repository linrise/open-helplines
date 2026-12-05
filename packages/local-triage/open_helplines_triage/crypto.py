# SPDX-License-Identifier: Apache-2.0
"""AES-256-GCM envelope encryption.

Two layers, two keys:

* KEK (master key) comes from the keystore (file / env / Keychain) and is only
  used to wrap and unwrap per-case DEKs.
* DEK is random per case and encrypts each record field with AES-256-GCM.

Nonces are never random per field: a 4-byte random prefix is chosen once per DEK
and an 8-byte counter is appended, so a (key, nonce) pair cannot repeat. AAD is
length-prefixed and binds the ciphertext to the ciphertext's purpose, the case
and the field name, so swapping two fields breaks authentication.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import secrets
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import Codes, TriageError

NONCE_BYTES = 12
KEY_BYTES = 32


def random_bytes(length: int) -> bytearray:
    return bytearray(secrets.token_bytes(length))


def zeroize(buffer: bytearray) -> None:
    """Overwrite a bytearray in place (best effort; Python may keep copies)."""
    if not buffer:
        return
    addr = ctypes.addressof((ctypes.c_char * len(buffer)).from_buffer(buffer))
    ctypes.memset(addr, 0, len(buffer))


def mlock_best_effort(buffer: bytearray) -> bool:
    """Ask the kernel to keep this buffer out of swap. Never fatal."""
    if not buffer:
        return False
    try:
        libc_name = ctypes.util.find_library("c")
        if not libc_name:
            return False
        libc = ctypes.CDLL(libc_name, use_errno=True)
        addr = ctypes.addressof((ctypes.c_char * len(buffer)).from_buffer(buffer))
        return libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buffer))) == 0
    except (OSError, AttributeError):  # pragma: no cover - platform dependent
        return False


def _length_prefixed(parts: list[bytes]) -> bytes:
    out = bytearray()
    for part in parts:
        out += struct.pack(">H", len(part))
        out += part
    return bytes(out)


def _aad(version: str, case_ref: str, purpose: str, field: str = "") -> bytes:
    return _length_prefixed(
        [version.encode("utf-8"), case_ref.encode("utf-8"), purpose.encode("utf-8"),
         field.encode("utf-8")]
    )


@dataclass(frozen=True)
class WrappedKey:
    key_id: str
    nonce: bytes
    ciphertext: bytes


@dataclass(frozen=True)
class EncryptedField:
    nonce: bytes
    ciphertext: bytes


class Kek:
    """Holds the key-encryption key and wraps per-case data keys."""

    def __init__(
        self,
        key: bytearray,
        *,
        key_id: str,
        version: str,
        mlock: bool,
        key_id_source: str = "keystore",
    ) -> None:
        if len(key) != KEY_BYTES:
            raise TriageError(Codes.KEY_INVALID, detail={"reason": "length"})
        self._key = key
        self._aead = AESGCM(bytes(key))
        self.key_id = key_id
        self._version = version
        self._mlock = mlock
        self._key_id_source = key_id_source
        self._locked = mlock_best_effort(key) if mlock else False

    @property
    def locked(self) -> bool:
        return self._locked

    def wrap(self, dek: bytearray, *, case_ref: str) -> WrappedKey:
        if len(dek) != KEY_BYTES:
            raise TriageError(Codes.KEY_INVALID, detail={"reason": "dek-length"})
        nonce = bytes(random_bytes(NONCE_BYTES))
        aad = _aad(self._version, case_ref, "dek-wrap")
        ciphertext = self._aead.encrypt(nonce, bytes(dek), aad)
        return WrappedKey(key_id=self.key_id, nonce=nonce, ciphertext=ciphertext)

    def unwrap(self, wrapped: WrappedKey, *, case_ref: str) -> bytearray:
        if wrapped.key_id != self.key_id:
            raise TriageError(Codes.DECRYPT_FAILED, detail={"reason": "key-id-mismatch"})
        try:
            plaintext = self._aead.decrypt(
                wrapped.nonce, wrapped.ciphertext, _aad(self._version, case_ref, "dek-wrap")
            )
        except InvalidTag as exc:
            raise TriageError(Codes.DECRYPT_FAILED, detail={"reason": "dek-unwrap"}) from exc
        dek = bytearray(plaintext)
        if len(dek) != KEY_BYTES:
            zeroize(dek)
            raise TriageError(Codes.DECRYPT_FAILED, detail={"reason": "dek-length"})
        return dek

    def close(self) -> None:
        zeroize(self._key)
        self._aead = AESGCM(bytes(KEY_BYTES))


class FieldCipher:
    """Per-case DEK wrapper that encrypts fields with counter-based nonces."""

    def __init__(
        self,
        dek: bytearray,
        *,
        case_ref: str,
        version: str,
        prefix_bytes: int,
        counter_bytes: int,
    ) -> None:
        if len(dek) != KEY_BYTES:
            raise TriageError(Codes.KEY_INVALID, detail={"reason": "dek-length"})
        if prefix_bytes + counter_bytes != NONCE_BYTES:
            raise TriageError(Codes.CONFIG_INVALID, detail={"key": "crypto.nonce_prefix_bytes"})
        self._dek = dek
        self._aead = AESGCM(bytes(dek))
        self._case_ref = case_ref
        self._version = version
        self._prefix = bytes(random_bytes(prefix_bytes))
        self._counter_bytes = counter_bytes
        self._counter = 0
        self._max_counter = 1 << (8 * counter_bytes)

    def _next_nonce(self) -> bytes:
        if self._counter >= self._max_counter:
            raise TriageError(Codes.NONCE_EXHAUSTED, detail={"case": "counter"})
        counter = self._counter.to_bytes(self._counter_bytes, "big")
        self._counter += 1
        return self._prefix + counter

    def encrypt(self, field: str, plaintext: str) -> EncryptedField:
        nonce = self._next_nonce()
        ciphertext = self._aead.encrypt(
            nonce, plaintext.encode("utf-8"), _aad(self._version, self._case_ref, "field", field)
        )
        return EncryptedField(nonce=nonce, ciphertext=ciphertext)

    def decrypt(self, field: str, encrypted: EncryptedField) -> str:
        try:
            plaintext = self._aead.decrypt(
                encrypted.nonce,
                encrypted.ciphertext,
                _aad(self._version, self._case_ref, "field", field),
            )
        except InvalidTag as exc:
            raise TriageError(Codes.DECRYPT_FAILED, detail={"reason": "field"}) from exc
        return plaintext.decode("utf-8")

    def close(self) -> None:
        zeroize(self._dek)
        self._aead = AESGCM(bytes(KEY_BYTES))


def new_dek() -> bytearray:
    dek = random_bytes(KEY_BYTES)
    return dek


def key_id_for(key: bytearray) -> str:
    """Stable, non-reversible identifier for a KEK (never the key itself)."""
    import hashlib

    return hashlib.sha256(b"open-helplines-triage/kek-id\x00" + bytes(key)).hexdigest()[:16]


def key_file_mode_is_safe(path: str | os.PathLike[str]) -> bool:
    mode = os.stat(path).st_mode & 0o777
    return mode & 0o077 == 0
