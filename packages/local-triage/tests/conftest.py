# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures: a throwaway config, keys, store and sample documents."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = ROOT / "config"
sys.path.insert(0, str(ROOT))

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore[no-redef]

from open_helplines_triage.config import load_settings  # noqa: E402
from open_helplines_triage.crypto import Kek  # noqa: E402
from open_helplines_triage.keystore import build_kek, init_key_file  # noqa: E402
from open_helplines_triage.store import CaseStore  # noqa: E402

if TYPE_CHECKING:
    from open_helplines_triage.pipeline import Ingestor


# --------------------------------------------------------------------------- #
# minimal TOML writer (stdlib has a reader only)
# --------------------------------------------------------------------------- #
def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{text}"'


def _toml_dump(data: dict[str, Any], prefix: tuple[str, ...] = ()) -> str:
    lines: list[str] = []
    scalars = {k: v for k, v in data.items() if not isinstance(v, dict)}
    tables = {k: v for k, v in data.items() if isinstance(v, dict)}
    if prefix and (scalars or not tables):
        lines.append("[" + ".".join(prefix) + "]")
    for key, value in scalars.items():
        lines.append(f"{key} = {_toml_value(value)}")
    if lines:
        lines.append("")
    for key, value in tables.items():
        lines.append(_toml_dump(value, (*prefix, key)))
    return "\n".join(lines)


def write_config(tmp_path: Path, **overrides: Any) -> Path:
    raw = tomllib.loads((CONFIG_DIR / "triage.toml").read_text(encoding="utf-8"))
    raw["base_dir"] = str(tmp_path)
    raw["server"]["port"] = 0
    raw["storage"]["data_dir"] = str(tmp_path / "data")
    raw["crypto"]["key_file"] = str(tmp_path / "keys" / "master.key")
    raw["logging"]["file"] = str(tmp_path / "log" / "triage.jsonl")
    raw["parser"]["profile"]["file"] = str(CONFIG_DIR / "profiles.toml")
    raw["triage"]["rules_file"] = str(CONFIG_DIR / "risk_rules.toml")
    raw["triage"]["schema_file"] = str(CONFIG_DIR / "canonical.schema.json")
    for section, values in overrides.items():
        if isinstance(values, dict):
            raw.setdefault(section, {}).update(values)
        else:
            raw[section] = values
    path = tmp_path / "config" / "triage.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_toml_dump(raw), encoding="utf-8")
    return path


@pytest.fixture
def config_path(tmp_path: Path) -> Path:
    return write_config(tmp_path)


@pytest.fixture
def settings(config_path: Path):
    return load_settings(config_path, environ={})


@pytest.fixture
def kek(settings) -> Kek:
    init_key_file(settings.crypto.key_file, mode=0o600)
    handle = build_kek(settings, environ={})
    yield handle
    handle.close()


@pytest.fixture
def store(settings, kek) -> CaseStore:
    instance = CaseStore(settings, kek).open()
    yield instance
    instance.close()


@pytest.fixture
def ingestor(settings, store, kek) -> Ingestor:
    from open_helplines_triage.pipeline import Ingestor
    from open_helplines_triage.triage import Classifier, load_rules

    classifier = Classifier(
        load_rules(settings.triage.rules_file),
        negation_window=settings.triage.negation_window_chars,
        passed_tense_window=settings.triage.passed_tense_window_chars,
    )
    return Ingestor(settings, store, kek=kek, classifier=classifier)


# --------------------------------------------------------------------------- #
# document builders
# --------------------------------------------------------------------------- #
@pytest.fixture
def make_docx(tmp_path: Path):
    def build(paragraphs: list[str], table: list[list[str]] | None = None) -> Path:
        from docx import Document

        document = Document()
        for text in paragraphs:
            document.add_paragraph(text)
        if table:
            rows = len(table)
            cols = max(len(row) for row in table)
            grid = document.add_table(rows=rows, cols=cols)
            for row_index, row in enumerate(table):
                for col_index, value in enumerate(row):
                    grid.cell(row_index, col_index).text = value
        path = tmp_path / "note.docx"
        document.save(path)
        return path

    return build


@pytest.fixture
def make_xlsx(tmp_path: Path):
    def build(rows: list[list[Any]], sheet_name: str = "상담기록") -> Path:
        from openpyxl import Workbook

        workbook = Workbook()
        sheet = workbook.active
        sheet.title = sheet_name
        for row in rows:
            sheet.append(row)
        path = tmp_path / "note.xlsx"
        workbook.save(path)
        return path

    return build


@pytest.fixture
def make_pdf(tmp_path: Path):
    def build(lines: list[str] | list[list[str]], *, pages: int = 1, encrypted: bool = False) -> Path:
        from reportlab.pdfgen import canvas

        path = tmp_path / ("note-encrypted.pdf" if encrypted else "note.pdf")
        buffer = io.BytesIO()
        pdf = canvas.Canvas(buffer, pagesize=(595, 842))
        for page in range(pages):
            content = lines if pages == 1 else (lines[page] if page < len(lines) else [])
            if isinstance(content, str):
                content = [content]
            y = 800
            for line in content:
                pdf.drawString(50, y, line)
                y -= 18
            pdf.showPage()
        pdf.save()
        raw = buffer.getvalue()
        if encrypted:
            from pypdf import PdfReader, PdfWriter

            reader = PdfReader(io.BytesIO(raw))
            writer = PdfWriter()
            for page in reader.pages:
                writer.add_page(page)
            writer.encrypt("secret-password")
            out = io.BytesIO()
            writer.write(out)
            raw = out.getvalue()
        path.write_bytes(raw)
        return path

    return build


HWPX_SECTION = """<?xml version="1.0" encoding="UTF-8"?>
<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section"
        xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">
{payer}
</hs:sec>
"""


def _hwpx_paragraph(text: str) -> str:
    return f"<hp:p><hp:run><hp:t>{text}</hp:t></hp:run></hp:p>"


@pytest.fixture
def make_hwpx(tmp_path: Path):
    def build(paragraphs: list[str], table: list[list[str]] | None = None) -> Path:
        body = "\n".join(_hwpx_paragraph(text) for text in paragraphs)
        if table:
            rows = []
            for row in table:
                cells = "".join(
                    f"<hp:tc>{_hwpx_paragraph(cell)}</hp:tc>" for cell in row
                )
                rows.append(f"<hp:tr>{cells}</hp:tr>")
            body += "<hp:tbl>" + "".join(rows) + "</hp:tbl>"
        section = HWPX_SECTION.replace("{payer}", body)
        path = tmp_path / "note.hwpx"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("mimetype", "application/hwp+zip")
            archive.writestr("version.xml", "<version><app>test</app></version>")
            archive.writestr("Contents/content.hpf", "<package/>")
            archive.writestr("Contents/section0.xml", section)
        return path

    return build


@pytest.fixture
def make_zip(tmp_path: Path):
    def build(entries: dict[str, bytes], name: str = "payload.zip") -> Path:
        path = tmp_path / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for entry_name, data in entries.items():
                archive.writestr(entry_name, data)
        return path

    return build


@pytest.fixture
def canary() -> str:
    return "LEAKCANARY-7f3c9a2e-DO-NOT-LOG"
