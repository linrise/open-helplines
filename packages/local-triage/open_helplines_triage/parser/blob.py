# SPDX-License-Identifier: Apache-2.0
"""Immutable original-bytes store, encrypted at rest.

The address is the SHA-256 of the plaintext, so a re-parse after an adapter fix
reads exactly what the operator handed in and a modified file can never
overwrite an earlier one. The bytes themselves are encrypted with a per-blob
DEK wrapped by the keystore KEK — with FileVault off (D1) a plaintext copy of a
counselling note on disk would defeat the rest of the storage design.

File layout::

    "OHB1" | version(1) | nonce(12) | wrap_nonce(12) | wrap_len(2)
           | wrapped DEK | ciphertext (AES-256-GCM, tag included)
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass
from pathlib import Path

from ..crypto import EncryptedField, FieldCipher, Kek, new_dek, zeroize
from ..errors import Codes, TriageError

MAGIC = b"OHB1"
VERSION = 1
_HEADER = struct.Struct(">4sB12s12sH")


@dataclass(frozen=True)
class BlobRef:
    sha256: str
    size: int
    path: Path


class BlobStore:
    def __init__(
        self,
        root: Path,
        *,
        max_bytes: int,
        file_mode: int,
        dir_mode: int,
        kek: Kek,
        ad_version: str = "v1",
        nonce_prefix_bytes: int = 4,
        nonce_counter_bytes: int = 8,
    ) -> None:
        self._root = root
        self._max_bytes = max_bytes
        self._file_mode = file_mode
        self._dir_mode = dir_mode
        self._kek = kek
        self._ad_version = ad_version
        self._prefix_bytes = nonce_prefix_bytes
        self._counter_bytes = nonce_counter_bytes

    def put(self, data: bytes) -> BlobRef:
        if len(data) > self._max_bytes:
            raise TriageError(Codes.TOO_LARGE, detail={"limit": self._max_bytes})
        digest = hashlib.sha256(data).hexdigest()
        target = self._root / digest[:2] / f"{digest[2:]}.bin"
        if target.exists():
            existing = self.get(BlobRef(digest, len(data), target))
            if hashlib.sha256(existing).hexdigest() != digest:  # pragma: no cover - collision
                raise TriageError(Codes.STORE_FAILED, detail={"reason": "blob-mismatch"})
            return BlobRef(digest, len(data), target)

        target.parent.mkdir(parents=True, exist_ok=True, mode=self._dir_mode)
        os.chmod(target.parent, self._dir_mode)
        payload = self._seal(digest, data)
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, self._file_mode)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        os.chmod(target, self._file_mode)
        return BlobRef(digest, len(data), target)

    def read(self, ref: BlobRef) -> bytes:
        return self.get(ref)

    def get(self, ref: BlobRef) -> bytes:
        raw = ref.path.read_bytes()
        data = self._open(ref.sha256, raw)
        if hashlib.sha256(data).hexdigest() != ref.sha256:
            raise TriageError(Codes.CORRUPT, detail={"reason": "blob-hash"})
        return data

    def verify(self, ref: BlobRef) -> bool:
        try:
            self.get(ref)
        except (OSError, TriageError):
            return False
        return True

    # -- envelope --------------------------------------------------------- #
    def _seal(self, digest: str, data: bytes) -> bytes:
        dek = new_dek()
        cipher = FieldCipher(
            dek,
            case_ref=f"blob:{digest}",
            version=self._ad_version,
            prefix_bytes=self._prefix_bytes,
            counter_bytes=self._counter_bytes,
        )
        try:
            wrapped = self._kek.wrap(dek, case_ref=f"blob:{digest}")
            # latin-1 maps bytes 0-255 one-to-one, so the round trip is lossless.
            encrypted = cipher.encrypt("blob", data.decode("latin-1"))
        finally:
            cipher.close()
        body = encrypted.ciphertext
        header = _HEADER.pack(
            MAGIC, VERSION, encrypted.nonce, wrapped.nonce, len(wrapped.ciphertext)
        )
        return header + wrapped.ciphertext + body

    def _open(self, digest: str, raw: bytes) -> bytes:
        if len(raw) < _HEADER.size:
            raise TriageError(Codes.CORRUPT, detail={"reason": "blob-header"})
        magic, version, nonce, wrap_nonce, wrap_len = _HEADER.unpack_from(raw, 0)
        if magic != MAGIC or version != VERSION:
            raise TriageError(Codes.CORRUPT, detail={"reason": "blob-version"})
        offset = _HEADER.size
        wrapped_ct = raw[offset : offset + wrap_len]
        body = raw[offset + wrap_len :]
        from ..crypto import WrappedKey

        wrapped = WrappedKey(key_id=self._kek.key_id, nonce=wrap_nonce, ciphertext=wrapped_ct)
        dek = self._kek.unwrap(wrapped, case_ref=f"blob:{digest}")
        cipher = FieldCipher(
            dek,
            case_ref=f"blob:{digest}",
            version=self._ad_version,
            prefix_bytes=self._prefix_bytes,
            counter_bytes=self._counter_bytes,
        )
        try:
            text = cipher.decrypt("blob", EncryptedField(nonce=nonce, ciphertext=body))
            return text.encode("latin-1")
        except UnicodeEncodeError as exc:  # pragma: no cover - defensive
            raise TriageError(Codes.CORRUPT, detail={"reason": "blob-encoding"}) from exc
        finally:
            zeroize(dek)
