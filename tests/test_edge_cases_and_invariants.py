"""Tests for clean-file pass-through, non-destructive guarantees, SARIF output, and public repo purity."""

from __future__ import annotations

import re
from pathlib import Path

from tests.conftest import build_zip_bytes
from vdr_ooxml_metadata_sanitizer.sanitizer import inspect_file, sanitize_file, to_sarif

REPO_ROOT = Path(__file__).resolve().parent.parent
CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
FORBIDDEN_TOKENS = (
    "domain:business",
    "TOKQOR",
    "tokqor",
    "Portfolio Rank",
    "Prototype #",
    "MCDA",
    "Swarm Run",
    "Trojan-Horse",
    "Founder Stack",
    "BWI",
    "Ideality",
    "Code Nodes",
)


def test_clean_xlsx_has_zero_findings(tmp_path: Path) -> None:
    """A clean .xlsx without hidden sheets, comments, external links, or PII yields zero findings."""
    clean_bytes = build_zip_bytes(
        {
            "[Content_Types].xml": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                '<Override PartName="/xl/workbook.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                '<Override PartName="/xl/worksheets/sheet1.xml" '
                'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                "</Types>"
            ),
            "_rels/.rels": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
                'Target="xl/workbook.xml"/>'
                "</Relationships>"
            ),
            "xl/workbook.xml": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="Overview" sheetId="1" r:id="rId1"/></sheets>'
                "</workbook>"
            ),
            "xl/_rels/workbook.xml.rels": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                'Target="worksheets/sheet1.xml"/>'
                "</Relationships>"
            ),
            "xl/worksheets/sheet1.xml": (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<sheetData><row r="1"><c r="A1"><v>100</v></c></row></sheetData>'
                "</worksheet>"
            ),
        }
    )
    clean_path = tmp_path / "clean.xlsx"
    clean_path.write_bytes(clean_bytes)
    report = inspect_file(clean_path)
    assert report.total_findings == 0
    cert = sanitize_file(clean_path)
    assert cert.output_path.endswith(".sanitized.xlsx")
    assert len(cert.removed_parts) == 0


def test_sarif_v210_structure(leaky_xlsx_path: Path) -> None:
    """SARIF output conforms to v2.1.0 schema structure."""
    report = inspect_file(leaky_xlsx_path)
    sarif = to_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "vdr-ooxml-metadata-sanitizer"
    assert len(run["results"]) == report.total_findings


def test_public_repo_purity_english_only_and_zero_internal_leakage() -> None:
    """Enforce 100% English-only content and zero internal framework tokens across the entire repo."""
    self_path = Path(__file__).resolve()
    text_extensions = {".py", ".toml", ".md", ".rs", ".txt", ".json", ".yml", ".yaml", ".css", ".js", ".html"}

    for path in REPO_ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(
            part in {".git", "target", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache"}
            for part in path.parts
        ):
            continue
        if path.resolve() == self_path:
            continue
        if path.suffix.lower() not in text_extensions and path.name not in {"LICENSE"}:
            continue
        content = path.read_text(encoding="utf-8")
        assert not CYRILLIC_RE.search(content), f"Cyrillic character found in {path}"
        for token in FORBIDDEN_TOKENS:
            assert token not in content, f"Forbidden internal token {token!r} found in {path}"
