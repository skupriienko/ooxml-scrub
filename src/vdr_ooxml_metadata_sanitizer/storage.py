"""SQLite WAL WORM certificate vault for sanitization audit trails."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from vdr_ooxml_metadata_sanitizer.models import SanitizationCertificate


class CertificateVault:
    """Append-only (WORM) SQLite WAL store for SanitizationCertificate audit records."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS certificates (
                    certificate_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    format TEXT NOT NULL,
                    input_sha256 TEXT NOT NULL,
                    output_sha256 TEXT NOT NULL,
                    total_findings INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS prevent_cert_update
                BEFORE UPDATE ON certificates
                BEGIN
                    SELECT RAISE(ABORT, 'WORM vault: certificates cannot be modified');
                END;
                """
            )
            conn.execute(
                """
                CREATE TRIGGER IF NOT EXISTS prevent_cert_delete
                BEFORE DELETE ON certificates
                BEGIN
                    SELECT RAISE(ABORT, 'WORM vault: certificates cannot be deleted');
                END;
                """
            )

    def record(self, cert: SanitizationCertificate) -> None:
        """Persist a SanitizationCertificate into the WORM vault."""
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO certificates (
                    certificate_id, created_at, filename, format,
                    input_sha256, output_sha256, total_findings, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    cert.certificate_id,
                    cert.created_at,
                    cert.filename,
                    cert.format.value,
                    cert.input_sha256,
                    cert.output_sha256,
                    cert.total_findings,
                    cert.model_dump_json(),
                ),
            )

    def list_certificates(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return stored certificate summaries ordered newest-first."""
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT certificate_id, created_at, filename, format,
                       input_sha256, output_sha256, total_findings, payload_json
                FROM certificates
                ORDER BY created_at DESC
                LIMIT ?;
                """,
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(str(item.pop("payload_json")))
            results.append(item)
        return results
