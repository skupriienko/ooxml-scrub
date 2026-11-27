"""Unified OOXML inspection, sanitization, SHA-256 certificate, and SARIF v2.1.0 orchestration."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vdr_ooxml_metadata_sanitizer.docx_sanitizer import process_docx
from vdr_ooxml_metadata_sanitizer.models import (
    InspectionReport,
    LeakFinding,
    OoxmlFormat,
    SanitizationCertificate,
    Severity,
)
from vdr_ooxml_metadata_sanitizer.opc import (
    detect_ooxml_format,
    prune_opc_graph,
    read_opc_package,
    scrub_doc_props,
    write_opc_package,
)
from vdr_ooxml_metadata_sanitizer.pptx_sanitizer import process_pptx
from vdr_ooxml_metadata_sanitizer.xlsx_sanitizer import process_xlsx


def _run_pipeline(
    raw_bytes: bytes,
    filename: str,
    *,
    sanitize: bool,
) -> tuple[OoxmlFormat, list[LeakFinding], set[str], list[str], bytes]:
    """Run format detection, docProps scrubbing, format-specific sanitization, and OPC graph pruning."""
    parts = read_opc_package(raw_bytes)
    fmt = detect_ooxml_format(parts, filename=filename)

    prop_findings, prop_removed, prop_modified = scrub_doc_props(parts, sanitize=sanitize)
    if fmt == OoxmlFormat.XLSX:
        fmt_findings, fmt_removed, fmt_modified = process_xlsx(parts, sanitize=sanitize)
    elif fmt == OoxmlFormat.DOCX:
        fmt_findings, fmt_removed, fmt_modified = process_docx(parts, sanitize=sanitize)
    else:
        fmt_findings, fmt_removed, fmt_modified = process_pptx(parts, sanitize=sanitize)

    all_findings = prop_findings + fmt_findings
    removed_parts = prop_removed | fmt_removed
    modified_parts = list(dict.fromkeys(prop_modified + fmt_modified))

    output_bytes = raw_bytes
    if sanitize:
        opc_modified = prune_opc_graph(parts, removed_parts)
        modified_parts = list(dict.fromkeys(modified_parts + opc_modified))
        output_bytes = write_opc_package(parts)

    return fmt, all_findings, removed_parts, modified_parts, output_bytes


def inspect_bytes(raw_bytes: bytes, filename: str = "document.xlsx") -> InspectionReport:
    """Inspect in-memory OOXML bytes without modifying anything."""
    input_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    fmt, findings, _, _, _ = _run_pipeline(raw_bytes, filename, sanitize=False)
    return InspectionReport(
        filename=filename,
        format=fmt,
        input_sha256=input_sha256,
        total_findings=len(findings),
        findings=findings,
    )


def inspect_file(path: Path) -> InspectionReport:
    """Inspect an OOXML file on disk without modifying it."""
    return inspect_bytes(path.read_bytes(), filename=path.name)


def sanitize_bytes(
    raw_bytes: bytes,
    filename: str = "document.xlsx",
    output_path: str = "",
) -> tuple[bytes, SanitizationCertificate]:
    """Sanitize in-memory OOXML bytes and return (sanitized_bytes, SanitizationCertificate)."""
    input_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    fmt, findings, removed_parts, modified_parts, out_bytes = _run_pipeline(raw_bytes, filename, sanitize=True)
    output_sha256 = hashlib.sha256(out_bytes).hexdigest()
    risks_prevented = list(dict.fromkeys(f.risk_prevented for f in findings))
    cert = SanitizationCertificate(
        certificate_id=str(uuid.uuid4()),
        created_at=datetime.now(UTC).isoformat(),
        filename=filename,
        format=fmt,
        input_sha256=input_sha256,
        output_sha256=output_sha256,
        output_path=output_path,
        total_findings=len(findings),
        findings=findings,
        removed_parts=sorted(removed_parts),
        modified_parts=modified_parts,
        risks_prevented=risks_prevented,
    )
    return out_bytes, cert


def default_sanitized_path(input_path: Path) -> Path:
    """Return non-destructive <stem>.sanitized<ext> path next to input_path."""
    return input_path.with_name(f"{input_path.stem}.sanitized{input_path.suffix}")


def sanitize_file(input_path: Path, output_path: Path | None = None) -> SanitizationCertificate:
    """Non-destructively sanitize an OOXML file and write output to <stem>.sanitized.<ext> or output_path."""
    target = output_path if output_path is not None else default_sanitized_path(input_path)
    out_bytes, cert = sanitize_bytes(input_path.read_bytes(), filename=input_path.name, output_path=str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(out_bytes)
    return cert


def _sarif_level(severity: Severity) -> str:
    """Map finding Severity to SARIF v2.1.0 level."""
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def to_sarif(report: InspectionReport) -> dict[str, Any]:
    """Convert an InspectionReport into a SARIF v2.1.0 dictionary."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in report.findings:
        if finding.rule_id not in rules:
            rules[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.category.value,
                "shortDescription": {"text": finding.risk_prevented},
            }
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _sarif_level(finding.severity),
                "message": {"text": finding.summary},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": f"{report.filename}!/{finding.part_path}"}}}
                ],
            }
        )
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vdr-ooxml-metadata-sanitizer",
                        "version": "1.0.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
