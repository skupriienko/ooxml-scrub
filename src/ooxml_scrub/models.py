"""Pydantic models and enums for VDR OOXML inspection and sanitization."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class OoxmlFormat(StrEnum):
    """Supported ECMA-376 / ISO/IEC 29500 OOXML package formats."""

    XLSX = "xlsx"
    DOCX = "docx"
    PPTX = "pptx"


class RiskCategory(StrEnum):
    """Categorized OOXML metadata and hidden-content leak vectors."""

    HIDDEN_WORKSHEET = "hidden_worksheet"
    EXTERNAL_LINK = "external_link"
    PIVOT_CACHE = "pivot_cache"
    COMMENTS = "comments"
    PRINTER_SETTINGS = "printer_settings"
    CUSTOM_XML = "custom_xml"
    DOCUMENT_PROPERTIES = "document_properties"
    TRACKED_CHANGES = "tracked_changes"
    HIDDEN_TEXT = "hidden_text"
    SPEAKER_NOTES = "speaker_notes"
    HIDDEN_SLIDE = "hidden_slide"


class Severity(StrEnum):
    """Severity levels aligned with SARIF v2.1.0 mapping."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class LeakFinding(BaseModel):
    """Single detected metadata or hidden-content leak inside an OOXML package."""

    rule_id: str
    category: RiskCategory
    severity: Severity
    part_path: str
    summary: str
    risk_prevented: str
    remediation: str
    sample_excerpt: str | None = None


class InspectionReport(BaseModel):
    """Non-destructive inspection report for an OOXML document."""

    filename: str
    format: OoxmlFormat
    input_sha256: str
    total_findings: int
    findings: list[LeakFinding] = Field(default_factory=list)


class SanitizationCertificate(BaseModel):
    """Cryptographic SHA-256 certificate emitted after non-destructive sanitization."""

    certificate_id: str
    created_at: str
    filename: str
    format: OoxmlFormat
    input_sha256: str
    output_sha256: str
    output_path: str
    total_findings: int
    findings: list[LeakFinding] = Field(default_factory=list)
    removed_parts: list[str] = Field(default_factory=list)
    modified_parts: list[str] = Field(default_factory=list)
    risks_prevented: list[str] = Field(default_factory=list)
