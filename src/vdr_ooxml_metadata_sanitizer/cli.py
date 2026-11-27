"""Command-line interface for VDR OOXML Metadata Sanitizer."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

import uvicorn

from vdr_ooxml_metadata_sanitizer.api import build_demo_leaky_xlsx, create_app, is_valid_license_key
from vdr_ooxml_metadata_sanitizer.sanitizer import inspect_file, sanitize_bytes, sanitize_file, to_sarif


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(prog="vdr-ooxml-sanitizer", description="ECMA-376 / ISO-29500 VDR Sanitizer")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect an OOXML file without modifying it")
    p_inspect.add_argument("file", type=Path)
    p_inspect.add_argument("--json", action="store_true", help="Output JSON report")
    p_inspect.add_argument("--sarif", action="store_true", help="Output SARIF v2.1.0 report")

    p_sanitize = sub.add_parser("sanitize", help="Non-destructively sanitize an OOXML file")
    p_sanitize.add_argument("file", type=Path)
    p_sanitize.add_argument(
        "--output", type=Path, default=None, help="Output path (defaults to <stem>.sanitized.<ext>)"
    )
    p_sanitize.add_argument("--certificate", type=Path, default=None, help="Write SHA-256 certificate JSON to path")
    p_sanitize.add_argument("--json", action="store_true", help="Print certificate JSON to stdout")

    p_serve = sub.add_parser("serve", help="Run the strict-CSP Web UI and FastAPI server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8081)

    p_lic = sub.add_parser("verify-license", help="Verify a commercial or offline license key")
    p_lic.add_argument("license_key", nargs="?", default=os.environ.get("VDR_SANITIZER_LICENSE", ""))

    sub.add_parser("benchmark", help="Run in-memory throughput benchmark")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    args = build_parser().parse_args(argv)

    if args.command == "inspect":
        report = inspect_file(args.file)
        if args.sarif:
            print(json.dumps(to_sarif(report), indent=2))
        elif args.json:
            print(report.model_dump_json(indent=2))
        else:
            print(f"{report.filename} ({report.format.value}): {report.total_findings} findings")
            for f in report.findings:
                print(f"  - [{f.severity.value.upper()}] {f.rule_id} @ {f.part_path}: {f.summary}")
        return 0

    if args.command == "sanitize":
        cert = sanitize_file(args.file, output_path=args.output)
        if args.certificate is not None:
            args.certificate.parent.mkdir(parents=True, exist_ok=True)
            args.certificate.write_text(cert.model_dump_json(indent=2), encoding="utf-8")
        if args.json:
            print(cert.model_dump_json(indent=2))
        else:
            print(f"Sanitized -> {cert.output_path} (findings={cert.total_findings}, sha256={cert.output_sha256})")
        return 0

    if args.command == "serve":
        uvicorn.run(create_app(), host=args.host, port=args.port)
        return 0

    if args.command == "verify-license":
        valid = is_valid_license_key(args.license_key)
        print(json.dumps({"valid": valid}))
        return 0 if valid else 1

    if args.command == "benchmark":
        sample = build_demo_leaky_xlsx()
        iterations = 50
        start = time.perf_counter()
        for _ in range(iterations):
            sanitize_bytes(sample, filename="bench.xlsx")
        elapsed = time.perf_counter() - start
        print(
            json.dumps(
                {
                    "iterations": iterations,
                    "elapsed_sec": round(elapsed, 4),
                    "ops_per_sec": round(iterations / elapsed, 1),
                }
            )
        )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
