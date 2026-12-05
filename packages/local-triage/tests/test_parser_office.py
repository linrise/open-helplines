# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import zipfile

from open_helplines_triage.errors import Codes


def test_docx_paragraphs_and_table(make_docx, ingestor, store):
    path = make_docx(
        ["상담일시: 2026-12-05 14:30", "자유 서술: 잠을 못 자고 있습니다."],
        table=[["상담원", "A123"], ["특이사항", "보호자 동석"]],
    )
    result = ingestor.ingest_path(path)
    assert result.ok, result.error_code
    record = store.get_case(result.case_ref)
    assert record["occurred_at"] == "2026-12-05T14:30:00+09:00"
    assert record["operator"] == "A123"
    pointers = {entry["pointer"]: entry for entry in record["extra"]}
    assert pointers["/body/table/0/row/1/cell/1"]["label"] == "특이사항"
    assert pointers["/body/table/0/row/1/cell/1"]["value"] == "보호자 동석"
    assert record["source"]["adapter_id"] == "docx"
    assert record["source"]["adapter_ver"] == "0.1"


def test_xlsx_cells_and_unknown_labels(make_xlsx, ingestor, store):
    path = make_xlsx(
        [
            ["상담일시", "2026-12-05 14:30"],
            ["연령대", "50대"],
            ["성명", "박민수"],
            ["알 수 없는 항목", "XYZ-123"],
            ["비고", "재통화 예정"],
        ]
    )
    result = ingestor.ingest_path(path)
    assert result.ok, result.error_code
    record = store.get_case(result.case_ref)
    assert record["occurred_at"] == "2026-12-05T14:30:00+09:00"
    assert record["age_band"] == "50s"
    entries = {entry["value"]: entry for entry in record["extra"]}
    assert entries["XYZ-123"]["pointer"].endswith("/A4")
    assert entries["박민수"]["pii_like"] is True
    assert "재통화 예정" in entries


def test_hwpx_paragraphs_and_table(make_hwpx, ingestor, store):
    path = make_hwpx(
        ["상담일시: 2026-12-05 14:30", "상담경로: 전화", "본문 내용입니다."],
        table=[["보호자 연락처", "010-1234-5678"]],
    )
    result = ingestor.ingest_path(path)
    assert result.ok, result.error_code
    record = store.get_case(result.case_ref)
    assert record["occurred_at"] == "2026-12-05T14:30:00+09:00"
    assert record["channel"] == "phone"
    assert "본문 내용입니다." in record["text"]
    entries = {entry["value"]: entry for entry in record["extra"]}
    assert entries["010-1234-5678"]["pii_like"] is True


def test_hwpx_entity_declaration_is_refused(tmp_path, ingestor):
    payload = b"""<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section"
        xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">
  <hp:p><hp:run><hp:t>&xxe;</hp:t></hp:run></hp:p>
</hs:sec>"""
    path = tmp_path / "evil.hwpx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("mimetype", "application/hwp+zip")
        archive.writestr("Contents/section0.xml", payload)
    result = ingestor.ingest_path(path)
    assert result.ok is False
    assert result.error_code == Codes.XML_ENTITY


def test_hwp_is_answered_with_conversion_guidance(tmp_path, ingestor):

    path = tmp_path / "old.hwp"
    path.write_bytes(b"HWP Document File\x00\x00\x00\x00rest-of-binary")
    result = ingestor.ingest_path(path)
    assert result.ok is False
    assert result.error_code == Codes.FORMAT_CONVERT_REQUIRED
    assert ".hwpx" in (result.guidance or "")
    blobs = list((ingestor._settings.storage.blob_dir).rglob("*.bin"))
    assert blobs, "original bytes must be quarantined"


def test_ole_container_gets_a_conversion_hint(tmp_path, ingestor):
    path = tmp_path / "legacy.xls"
    path.write_bytes(bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 64)
    result = ingestor.ingest_path(path)
    assert result.ok is False
    assert result.error_code == Codes.FORMAT_UNSUPPORTED
    assert ".xlsx" in (result.guidance or "")
