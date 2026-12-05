# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os

import pytest

from open_helplines_triage.crypto import (
    KEY_BYTES,
    EncryptedField,
    FieldCipher,
    Kek,
    key_id_for,
    new_dek,
    zeroize,
)
from open_helplines_triage.errors import Codes, TriageError


def make_kek(key: bytes | None = None) -> Kek:
    return Kek(
        bytearray(key or os.urandom(KEY_BYTES)),
        key_id="test",
        version="v1",
        mlock=False,
    )


def test_envelope_roundtrip_and_key_separation():
    kek = make_kek()
    dek = new_dek()
    wrapped = kek.wrap(dek, case_ref="case-1")
    assert bytes(dek) not in wrapped.ciphertext
    recovered = kek.unwrap(wrapped, case_ref="case-1")
    assert bytes(recovered) == bytes(dek)
    assert bytes(recovered) != bytes(kek._key)  # KEK and DEK are different keys


def test_wrap_is_bound_to_the_case():
    kek = make_kek()
    dek = new_dek()
    wrapped = kek.wrap(dek, case_ref="case-1")
    with pytest.raises(TriageError) as info:
        kek.unwrap(wrapped, case_ref="case-2")
    assert info.value.code == Codes.DECRYPT_FAILED


def test_wrong_kek_cannot_unwrap():
    dek = new_dek()
    wrapped = make_kek().wrap(dek, case_ref="case-1")
    with pytest.raises(TriageError) as info:
        make_kek().unwrap(wrapped, case_ref="case-1")
    assert info.value.code == Codes.DECRYPT_FAILED


def test_field_cipher_roundtrip_and_aad_binding():
    dek = new_dek()
    cipher = FieldCipher(dek, case_ref="c", version="v1", prefix_bytes=4, counter_bytes=8)
    blob = cipher.encrypt("text", "상담 원문")
    assert cipher.decrypt("text", blob) == "상담 원문"
    with pytest.raises(TriageError) as info:
        cipher.decrypt("operator", blob)
    assert info.value.code == Codes.DECRYPT_FAILED


def test_tampered_ciphertext_is_rejected():
    dek = new_dek()
    cipher = FieldCipher(dek, case_ref="c", version="v1", prefix_bytes=4, counter_bytes=8)
    blob = cipher.encrypt("text", "원문")
    tampered = bytearray(blob.ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(TriageError):
        cipher.decrypt("text", EncryptedField(nonce=blob.nonce, ciphertext=bytes(tampered)))


def test_nonces_never_repeat():
    dek = new_dek()
    cipher = FieldCipher(dek, case_ref="c", version="v1", prefix_bytes=4, counter_bytes=8)
    nonces = {cipher.encrypt("text", str(index)).nonce for index in range(5000)}
    assert len(nonces) == 5000


def test_counter_exhaustion_fails_closed():
    dek = new_dek()
    cipher = FieldCipher(dek, case_ref="c", version="v1", prefix_bytes=11, counter_bytes=1)
    for _ in range(256):
        cipher.encrypt("text", "x")
    with pytest.raises(TriageError) as info:
        cipher.encrypt("text", "x")
    assert info.value.code == Codes.NONCE_EXHAUSTED


def test_zeroize_overwrites():
    buffer = bytearray(b"secret-material")
    zeroize(buffer)
    assert buffer == bytearray(len(buffer))


def test_key_id_is_stable_and_not_the_key():
    key = bytearray(os.urandom(KEY_BYTES))
    identifier = key_id_for(key)
    assert identifier == key_id_for(bytearray(key))
    assert identifier != key.hex()
    assert len(identifier) == 16


def test_kek_rejects_short_keys():
    with pytest.raises(TriageError) as info:
        Kek(bytearray(16), key_id="x", version="v1", mlock=False)
    assert info.value.code == Codes.KEY_INVALID
