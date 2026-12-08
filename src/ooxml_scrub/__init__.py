"""VDR OOXML Metadata Sanitizer: ECMA-376 / ISO/IEC 29500-1..4:2016 pre-upload deal room cleaner."""

from ooxml_scrub.models import (
    InspectionReport,
    LeakFinding,
    OoxmlFormat,
    RiskCategory,
    SanitizationCertificate,
    Severity,
)
from ooxml_scrub.opc import SanitizationError, SecurityViolationError
from ooxml_scrub.sanitizer import inspect_bytes, inspect_file, sanitize_bytes, sanitize_file, to_sarif

__version__ = "1.0.1"

__all__ = [
    "InspectionReport",
    "LeakFinding",
    "OoxmlFormat",
    "RiskCategory",
    "SanitizationCertificate",
    "SanitizationError",
    "SecurityViolationError",
    "Severity",
    "__version__",
    "inspect_bytes",
    "inspect_file",
    "sanitize_bytes",
    "sanitize_file",
    "to_sarif",
]
