"""Throughput benchmark for VDR OOXML Metadata Sanitizer."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from vdr_ooxml_metadata_sanitizer.api import build_demo_leaky_xlsx  # noqa: E402
from vdr_ooxml_metadata_sanitizer.sanitizer import inspect_bytes, sanitize_bytes  # noqa: E402


def main() -> None:
    """Run in-memory inspect and sanitize benchmarks."""
    sample = build_demo_leaky_xlsx()
    iterations = 100

    t0 = time.perf_counter()
    for _ in range(iterations):
        inspect_bytes(sample, filename="bench.xlsx")
    inspect_sec = time.perf_counter() - t0

    t1 = time.perf_counter()
    for _ in range(iterations):
        sanitize_bytes(sample, filename="bench.xlsx")
    sanitize_sec = time.perf_counter() - t1

    result = {
        "iterations": iterations,
        "payload_bytes": len(sample),
        "inspect_ops_per_sec": round(iterations / inspect_sec, 1),
        "sanitize_ops_per_sec": round(iterations / sanitize_sec, 1),
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
