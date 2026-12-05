# SPDX-License-Identifier: Apache-2.0
"""Encrypted case store (SQLite + field-level AES-256-GCM envelope encryption).

Layout
------
``cases``      : case_ref (clear), created_at, key_id, wrapped DEK (nonce + ct)
``case_fields``: one row per canonical field, encrypted with the case DEK.

The wrapped DEK row is the only copy of the DEK, so deleting a case row removes
the key and renders any leftover ciphertext unrecoverable (crypto-shredding),
which is the only deletion that is meaningful on an SSD.

All tunables (paths, journal mode, temp store, modes) come from the config file.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import FieldCipher, Kek, WrappedKey, new_dek
from .errors import Codes, TriageError
from .validation import RecordValidator

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    case_ref     TEXT PRIMARY KEY,
    created_at   TEXT NOT NULL,
    key_id       TEXT NOT NULL,
    wrap_nonce   BLOB NOT NULL,
    wrap_ct      BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS case_fields (
    case_ref     TEXT NOT NULL,
    field        TEXT NOT NULL,
    nonce        BLOB NOT NULL,
    ciphertext   BLOB NOT NULL,
    PRIMARY KEY (case_ref, field)
);
CREATE INDEX IF NOT EXISTS idx_case_fields_ref ON case_fields(case_ref);
"""


@contextmanager
def _umask(mask: int) -> Iterator[None]:
    previous = os.umask(mask)
    try:
        yield
    finally:
        os.umask(previous)


class CaseStore:
    def __init__(self, settings, kek: Kek) -> None:
        self._settings = settings
        self._kek = kek
        self._validator = RecordValidator(settings.triage.schema_file)
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None

    # -- lifecycle -------------------------------------------------------- #
    def open(self) -> CaseStore:
        storage = self._settings.storage
        storage.data_dir.mkdir(parents=True, exist_ok=True, mode=storage.dir_mode)
        os.chmod(storage.data_dir, storage.dir_mode)
        with _umask(0o077):
            conn = sqlite3.connect(
                str(storage.db_path),
                timeout=storage.busy_timeout_ms / 1000,
                check_same_thread=False,
                isolation_level=None,
            )
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA journal_mode={storage.journal_mode}")
        conn.execute(f"PRAGMA synchronous={storage.synchronous}")
        conn.execute(f"PRAGMA temp_store={storage.temp_store}")
        conn.execute(f"PRAGMA busy_timeout={storage.busy_timeout_ms}")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript(_SCHEMA)
        os.chmod(storage.db_path, storage.file_mode)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(storage.db_path) + suffix)
            if sidecar.exists():
                os.chmod(sidecar, storage.file_mode)
        self._conn = conn
        return self

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    @property
    def _connection(self) -> sqlite3.Connection:
        if self._conn is None:
            raise TriageError(Codes.STORE_FAILED, detail={"reason": "not-open"})
        return self._conn

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._connection
        with self._lock:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            else:
                conn.execute("COMMIT")

    # -- write ------------------------------------------------------------ #
    def put_case(self, fields: Mapping[str, Any], *, case_ref: str | None = None) -> str:
        reference = case_ref or str(uuid.uuid4())
        record = dict(fields)
        record["case_ref"] = reference
        record.setdefault("created_at", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        self._validator.validate(record)

        dek = new_dek()
        cipher = FieldCipher(
            dek,
            case_ref=reference,
            version=self._settings.crypto.associated_data_version,
            prefix_bytes=self._settings.crypto.nonce_prefix_bytes,
            counter_bytes=self._settings.crypto.nonce_counter_bytes,
        )
        try:
            wrapped: WrappedKey = self._kek.wrap(dek, case_ref=reference)
            encrypted = {
                name: cipher.encrypt(name, json.dumps(value, ensure_ascii=False))
                for name, value in record.items()
            }
            with self._tx() as conn:
                conn.execute(
                    "INSERT INTO cases (case_ref, created_at, key_id, wrap_nonce, wrap_ct)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (
                        reference,
                        record["created_at"],
                        wrapped.key_id,
                        wrapped.nonce,
                        wrapped.ciphertext,
                    ),
                )
                conn.executemany(
                    "INSERT INTO case_fields (case_ref, field, nonce, ciphertext)"
                    " VALUES (?, ?, ?, ?)",
                    [
                        (reference, name, blob.nonce, blob.ciphertext)
                        for name, blob in encrypted.items()
                    ],
                )
        finally:
            cipher.close()
        return reference

    # -- read ------------------------------------------------------------- #
    def get_case(self, case_ref: str) -> dict[str, Any]:
        with self._lock:
            row = self._connection.execute(
                "SELECT key_id, wrap_nonce, wrap_ct FROM cases WHERE case_ref = ?",
                (case_ref,),
            ).fetchone()
            if row is None:
                raise TriageError(Codes.CASE_NOT_FOUND)
            field_rows = self._connection.execute(
                "SELECT field, nonce, ciphertext FROM case_fields WHERE case_ref = ?",
                (case_ref,),
            ).fetchall()
        wrapped = WrappedKey(
            key_id=row["key_id"], nonce=bytes(row["wrap_nonce"]), ciphertext=bytes(row["wrap_ct"])
        )
        dek = self._kek.unwrap(wrapped, case_ref=case_ref)
        cipher = FieldCipher(
            dek,
            case_ref=case_ref,
            version=self._settings.crypto.associated_data_version,
            prefix_bytes=self._settings.crypto.nonce_prefix_bytes,
            counter_bytes=self._settings.crypto.nonce_counter_bytes,
        )
        try:
            from .crypto import EncryptedField

            record: dict[str, Any] = {}
            for field_row in field_rows:
                blob = EncryptedField(
                    nonce=bytes(field_row["nonce"]), ciphertext=bytes(field_row["ciphertext"])
                )
                record[field_row["field"]] = json.loads(cipher.decrypt(field_row["field"], blob))
        finally:
            cipher.close()
        return record

    def list_case_refs(self, *, limit: int = 100) -> list[str]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT case_ref FROM cases ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [row["case_ref"] for row in rows]

    # -- delete (crypto-shred) -------------------------------------------- #
    def delete_case(self, case_ref: str) -> int:
        """Delete rows; the wrapped DEK goes with them, so nothing stays readable."""
        with self._tx() as conn:
            exists = conn.execute(
                "SELECT 1 FROM cases WHERE case_ref = ?", (case_ref,)
            ).fetchone()
            if exists is None:
                raise TriageError(Codes.CASE_NOT_FOUND)
            fields = conn.execute(
                "DELETE FROM case_fields WHERE case_ref = ?", (case_ref,)
            ).rowcount
            conn.execute("DELETE FROM cases WHERE case_ref = ?", (case_ref,))
        return int(fields)

    # -- diagnostics ------------------------------------------------------ #
    def stats(self) -> dict[str, int]:
        with self._lock:
            cases = self._connection.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
            fields = self._connection.execute("SELECT COUNT(*) FROM case_fields").fetchone()[0]
        return {"cases": int(cases), "fields": int(fields)}

    def ciphertext_of(self, case_ref: str) -> list[bytes]:
        """Raw ciphertext blobs (used by tests to prove no plaintext reaches disk)."""
        with self._lock:
            rows = self._connection.execute(
                "SELECT ciphertext FROM case_fields WHERE case_ref = ?", (case_ref,)
            ).fetchall()
        return [bytes(row["ciphertext"]) for row in rows]
