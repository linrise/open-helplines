# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os
import stat

import pytest

from open_helplines_triage.crypto import EncryptedField, FieldCipher, new_dek
from open_helplines_triage.errors import Codes, TriageError
from open_helplines_triage.store import CaseStore

FIELDS = {
    "occurred_at": "2026-12-05T14:30:00+09:00",
    "channel": "phone",
    "age_band": "30s",
    "region_code": None,
    "risk_terms": ["suicidal_ideation"],
    "agency_refs": [],
    "operator": "A123",
    "text": "상담 원문입니다.",
    "source": {
        "format": "txt",
        "sha256": "0" * 64,
        "bytes": 12,
        "adapter_id": "txt",
        "adapter_ver": "0.1",
        "declared_extension": "txt",
    },
    "extra": [
        {
            "pointer": "/line/1",
            "label": "성명",
            "value": "홍길동",
            "type": "string",
            "conf": 1.0,
            "adapter": "txt@0.1",
            "pii_like": True,
        }
    ],
    "warnings": [],
}


def test_roundtrip(store: CaseStore):
    case_ref = store.put_case(FIELDS)
    record = store.get_case(case_ref)
    assert record["case_ref"] == case_ref
    assert record["text"] == "상담 원문입니다."
    assert record["extra"][0]["value"] == "홍길동"
    assert store.stats()["cases"] == 1


def test_schema_violation_is_refused(store: CaseStore):
    with pytest.raises(TriageError) as info:
        store.put_case({**FIELDS, "age_band": "middle"})
    assert info.value.code == Codes.SCHEMA_INVALID
    assert info.value.detail["path"].startswith("/age_band")


def test_file_permissions(store: CaseStore, settings):
    store.put_case(FIELDS)
    assert stat.S_IMODE(settings.storage.db_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(settings.storage.data_dir.stat().st_mode) == 0o700


def test_plaintext_never_reaches_disk(store: CaseStore, settings, canary: str):
    fields = {**FIELDS, "text": f"원문 {canary}"}
    case_ref = store.put_case(fields)
    raw = settings.storage.db_path.read_bytes()
    wal = settings.storage.db_path.with_name(settings.storage.db_path.name + "-wal")
    blobs = raw + (wal.read_bytes() if wal.exists() else b"")
    assert canary.encode() not in blobs
    assert "상담 원문".encode() not in blobs
    assert store.get_case(case_ref)["text"].endswith(canary)


def test_unknown_case(store: CaseStore):
    with pytest.raises(TriageError) as info:
        store.get_case("00000000-0000-4000-8000-000000000000")
    assert info.value.code == Codes.CASE_NOT_FOUND


def test_crypto_shred_removes_the_only_key_copy(store: CaseStore):
    case_ref = store.put_case(FIELDS)
    captured = store.ciphertext_of(case_ref)
    assert captured
    removed = store.delete_case(case_ref)
    assert removed == len(FIELDS) + 2  # required fields + case_ref + created_at
    with pytest.raises(TriageError) as info:
        store.get_case(case_ref)
    assert info.value.code == Codes.CASE_NOT_FOUND
    # What is captured cannot be decrypted without the (now deleted) wrapped DEK.
    cipher = FieldCipher(new_dek(), case_ref=case_ref, version="v1", prefix_bytes=4, counter_bytes=8)
    with pytest.raises(TriageError) as info:
        cipher.decrypt("text", EncryptedField(nonce=b"\x00" * 12, ciphertext=captured[0]))
    assert info.value.code == Codes.DECRYPT_FAILED


def test_wrong_master_key_cannot_read(settings, kek):
    store = CaseStore(settings, kek).open()
    case_ref = store.put_case(FIELDS)
    store.close()

    from open_helplines_triage.crypto import Kek

    other = Kek(bytearray(os.urandom(32)), key_id=kek.key_id, version="v1", mlock=False)
    reopened = CaseStore(settings, other).open()
    with pytest.raises(TriageError) as info:
        reopened.get_case(case_ref)
    assert info.value.code == Codes.DECRYPT_FAILED
    reopened.close()
