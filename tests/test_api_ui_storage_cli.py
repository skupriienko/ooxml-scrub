"""Tests for FastAPI endpoints, strict CSP Web UI, SQLite WAL WORM storage, licensing, MCP, and CLI."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import warnings
from pathlib import Path

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    from fastapi.testclient import TestClient

from vdr_ooxml_metadata_sanitizer.api import create_app
from vdr_ooxml_metadata_sanitizer.cli import main as cli_main
from vdr_ooxml_metadata_sanitizer.storage import CertificateVault


def test_ui_endpoints_strict_csp_and_no_inline_xss(tmp_path: Path) -> None:
    """Serve semantic HTML5 UI, CSS, and JS with strict CSP and zero inline scripts/styles/innerHTML."""
    app = create_app(db_path=tmp_path / "vault.db")
    client = TestClient(app)

    res_html = client.get("/")
    assert res_html.status_code == 200
    csp = res_html.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert res_html.headers.get("x-content-type-options") == "nosniff"
    assert "<script>" not in res_html.text.lower()
    assert "style=" not in res_html.text.lower()
    assert "<main" in res_html.text.lower()

    res_css = client.get("/ui.css")
    assert res_css.status_code == 200
    assert "--bg" in res_css.text

    res_js = client.get("/ui.js")
    assert res_js.status_code == 200
    assert "innerhtml" not in res_js.text.lower()
    assert "outerhtml" not in res_js.text.lower()
    assert "createelement" in res_js.text.lower()
    assert "textcontent" in res_js.text.lower()


def test_api_inspect_sanitize_and_demo_download(tmp_path: Path, leaky_xlsx_path: Path) -> None:
    """API /v1/inspect, /v1/sanitize, and /v1/demo/leaky-xlsx work end-to-end and store WORM certs."""
    db_path = tmp_path / "vault.db"
    app = create_app(db_path=db_path)
    client = TestClient(app)

    demo_res = client.get("/v1/demo/leaky-xlsx")
    assert demo_res.status_code == 200
    assert demo_res.content[:2] == b"PK"

    with leaky_xlsx_path.open("rb") as fh:
        inspect_res = client.post("/v1/inspect", files={"file": ("leaky.xlsx", fh, "application/octet-stream")})
    assert inspect_res.status_code == 200
    payload = inspect_res.json()
    assert payload["total_findings"] >= 7

    with leaky_xlsx_path.open("rb") as fh:
        san_res = client.post("/v1/sanitize", files={"file": ("leaky.xlsx", fh, "application/octet-stream")})
    assert san_res.status_code == 200
    assert san_res.content[:2] == b"PK"
    assert "x-vdr-input-sha256" in san_res.headers
    assert "x-vdr-output-sha256" in san_res.headers
    assert san_res.headers["x-vdr-input-sha256"] != san_res.headers["x-vdr-output-sha256"]

    vault = CertificateVault(db_path)
    certs = vault.list_certificates()
    assert len(certs) == 1
    assert certs[0]["output_sha256"] == san_res.headers["x-vdr-output-sha256"]


def test_license_enforcement_and_paddle_webhook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Enforce X-Vdr-Sanitizer-License when VDR_SANITIZER_ENFORCE_LICENSE=1 and verify Paddle HMAC."""
    monkeypatch.setenv("VDR_SANITIZER_ENFORCE_LICENSE", "1")
    monkeypatch.setenv("VDR_PADDLE_WEBHOOK_SECRET", "test-secret-123")
    app = create_app(db_path=tmp_path / "vault.db")
    client = TestClient(app)

    # Missing header -> 402
    res_denied = client.post("/v1/inspect", files={"file": ("a.xlsx", b"PK\x03\x04", "application/octet-stream")})
    assert res_denied.status_code == 402

    # Valid offline token -> accepted by /v1/license/verify
    offline_tok = "vdr_sanitizer_offline_acme_20271231"
    ver_res = client.post("/v1/license/verify", json={"license_key": offline_tok})
    assert ver_res.status_code == 200
    assert ver_res.json()["valid"] is True

    # Paddle webhook HMAC-SHA256 verification
    body = json.dumps({"event_type": "subscription.activated", "data": {"id": "sub_1"}}).encode()
    sig = hmac.new(b"test-secret-123", body, hashlib.sha256).hexdigest()
    wh_res = client.post(
        "/v1/webhooks/mor",
        content=body,
        headers={"Paddle-Signature": f"ts=1700000000;h1={sig}", "Content-Type": "application/json"},
    )
    assert wh_res.status_code == 200
    assert wh_res.json()["verified"] is True


def test_mcp_jsonrpc_and_cli_commands(
    tmp_path: Path, leaky_xlsx_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Test /mcp JSON-RPC 2.0 tools/list and CLI inspect/sanitize with --json and --sarif."""
    app = create_app(db_path=tmp_path / "vault.db")
    client = TestClient(app)
    mcp_res = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert mcp_res.status_code == 200
    tools = mcp_res.json()["result"]["tools"]
    assert any(t["name"] == "inspect_ooxml" for t in tools)

    rc = cli_main(["inspect", str(leaky_xlsx_path), "--sarif"])
    assert rc == 0
    captured = capsys.readouterr().out
    sarif = json.loads(captured)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 7

    out_path = tmp_path / "clean.xlsx"
    cert_path = tmp_path / "cert.json"
    rc_san = cli_main(["sanitize", str(leaky_xlsx_path), "--output", str(out_path), "--certificate", str(cert_path)])
    assert rc_san == 0
    assert out_path.exists()
    assert cert_path.exists()
    assert os.path.getsize(out_path) > 0


def test_worm_vault_blocks_mutation_and_cli_verify_license(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """WORM SQLite vault rejects UPDATE/DELETE and CLI verify-license validates keys."""
    import contextlib
    import sqlite3

    from tests.conftest import make_leaky_xlsx_bytes
    from vdr_ooxml_metadata_sanitizer.sanitizer import sanitize_bytes

    db_path = tmp_path / "worm.db"
    vault = CertificateVault(db_path)
    _, real_cert = sanitize_bytes(make_leaky_xlsx_bytes(), filename="deal.xlsx")
    vault.record(real_cert)

    with (
        contextlib.closing(sqlite3.connect(db_path)) as conn,
        pytest.raises(sqlite3.DatabaseError, match="WORM"),
    ):
        conn.execute("DELETE FROM certificates WHERE certificate_id = ?", (real_cert.certificate_id,))

    assert cli_main(["verify-license", "vdr_sanitizer_offline_acme_20271231"]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert cli_main(["verify-license", "invalid-key"]) == 1
