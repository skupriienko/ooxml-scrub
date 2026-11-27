"""Tests for SpreadsheetML (.xlsx) ECMA-376 / ISO/IEC 29500-1 §18 sanitization."""

from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from tests.conftest import make_leaky_xlsx_bytes
from vdr_ooxml_metadata_sanitizer.models import RiskCategory
from vdr_ooxml_metadata_sanitizer.opc import SanitizationError
from vdr_ooxml_metadata_sanitizer.sanitizer import inspect_file, sanitize_file


def test_xlsx_inspect_detects_all_leak_categories(leaky_xlsx_path: Path) -> None:
    """Inspect mode detects hidden/veryHidden sheets, external links, pivot cache, comments, printer, docProps."""
    report = inspect_file(leaky_xlsx_path)
    categories = {finding.category for finding in report.findings}
    assert RiskCategory.HIDDEN_WORKSHEET in categories
    assert RiskCategory.EXTERNAL_LINK in categories
    assert RiskCategory.PIVOT_CACHE in categories
    assert RiskCategory.COMMENTS in categories
    assert RiskCategory.PRINTER_SETTINGS in categories
    assert RiskCategory.CUSTOM_XML in categories
    assert RiskCategory.DOCUMENT_PROPERTIES in categories
    assert report.total_findings >= 7


def test_xlsx_sanitize_removes_hidden_sheets_and_scrubs_defined_names(leaky_xlsx_path: Path) -> None:
    """Sanitizing .xlsx removes hidden/veryHidden sheets, their definedNames, and sets calcPr fullCalcOnLoad."""
    original_sha = hashlib.sha256(leaky_xlsx_path.read_bytes()).hexdigest()
    cert = sanitize_file(leaky_xlsx_path)
    assert cert.input_sha256 == original_sha
    assert cert.output_sha256 != original_sha
    assert leaky_xlsx_path.read_bytes() and hashlib.sha256(leaky_xlsx_path.read_bytes()).hexdigest() == original_sha

    out = Path(cert.output_path)
    with zipfile.ZipFile(out, "r") as zf:
        wb_xml = ET.fromstring(zf.read("xl/workbook.xml"))
        ns = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
        sheets = wb_xml.findall(".//s:sheet", ns)
        assert [s.attrib["name"] for s in sheets] == ["Summary"]

        defined_names = [dn.attrib["name"] for dn in wb_xml.findall(".//s:definedName", ns)]
        assert "PublicEBITDA" in defined_names
        assert "LeakedPool" not in defined_names
        assert "ExternalValuation" not in defined_names

        assert wb_xml.find(".//s:externalReferences", ns) is None
        calc_pr = wb_xml.find(".//s:calcPr", ns)
        assert calc_pr is not None
        assert calc_pr.attrib.get("fullCalcOnLoad") == "1"


def test_xlsx_neutralizes_external_formulas_preserving_cached_values(leaky_xlsx_path: Path) -> None:
    """External [n]! formula references are neutralized while preserving <v> cached values."""
    cert = sanitize_file(leaky_xlsx_path)
    with zipfile.ZipFile(cert.output_path, "r") as zf:
        sheet1 = ET.fromstring(zf.read("xl/worksheets/sheet1.xml"))
        ns = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
        cell_a1 = sheet1.find(".//s:c[@r='A1']", ns)
        assert cell_a1 is not None
        assert cell_a1.find("s:f", ns) is None
        val_a1 = cell_a1.find("s:v", ns)
        assert val_a1 is not None
        assert val_a1.text == "42500000"
        # Internal formula SUM(A1:A1) must remain intact
        cell_b1 = sheet1.find(".//s:c[@r='B1']", ns)
        assert cell_b1 is not None
        assert cell_b1.find("s:f", ns) is not None


def test_xlsx_pivot_cache_definition_reset_and_docprops_scrubbed(leaky_xlsx_path: Path) -> None:
    """Pivot cache sets saveData=0 and refreshOnLoad=1; docProps/core.xml and app.xml are scrubbed."""
    cert = sanitize_file(leaky_xlsx_path)
    with zipfile.ZipFile(cert.output_path, "r") as zf:
        pivot_def = ET.fromstring(zf.read("xl/pivotCache/pivotCacheDefinition1.xml"))
        assert pivot_def.attrib.get("saveData") == "0"
        assert pivot_def.attrib.get("refreshOnLoad") == "1"

        core_xml = ET.fromstring(zf.read("docProps/core.xml"))
        for elem in core_xml.iter():
            assert elem.text not in {"Jane Analyst", "Deal Partner", "Internal M&A Draft", "confidential, project-apex"}

        app_xml = ET.fromstring(zf.read("docProps/app.xml"))
        for elem in app_xml.iter():
            assert elem.text not in {"Apex Capital Partners LLC", "Managing Director", "\\\\fileserver01\\deals\\apex"}


def test_xlsx_all_sheets_hidden_raises_clear_error(tmp_path: Path) -> None:
    """Refuse to produce an invalid workbook with zero visible sheets."""
    bad_xlsx = tmp_path / "all_hidden.xlsx"
    bad_xlsx.write_bytes(make_leaky_xlsx_bytes(all_hidden=True))
    with pytest.raises(SanitizationError, match="visible"):
        sanitize_file(bad_xlsx)
