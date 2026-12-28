"""Example: Inspect and sanitize an in-memory OOXML workbook for Virtual Data Room upload."""

from __future__ import annotations

from ooxml_scrub import inspect_bytes, sanitize_bytes, to_sarif
from ooxml_scrub.api import build_demo_leaky_xlsx


def main() -> None:
    leaky_xlsx = build_demo_leaky_xlsx()

    report = inspect_bytes(leaky_xlsx, filename="deal_model.xlsx")
    print(f"pre_scrub_findings={report.total_findings}")
    for finding in report.findings:
        print(f"  - [{finding.severity.value}] {finding.rule_id} @ {finding.part_path}")

    sarif = to_sarif(report)
    print(f"sarif_version={sarif['version']} runs={len(sarif['runs'])}")

    clean_bytes, cert = sanitize_bytes(leaky_xlsx, filename="deal_model.xlsx")
    print(f"sanitized_bytes={len(clean_bytes)} output_sha256={cert.output_sha256}")

    post_report = inspect_bytes(clean_bytes, filename="deal_model.sanitized.xlsx")
    print(f"post_scrub_findings={post_report.total_findings}")
    assert post_report.total_findings == 0  # noqa: S101


if __name__ == "__main__":
    main()
