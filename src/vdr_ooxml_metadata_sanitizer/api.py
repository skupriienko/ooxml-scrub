"""FastAPI application, licensing middleware, Paddle HMAC webhook, and MCP JSON-RPC 2.0 endpoint."""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import zipfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from vdr_ooxml_metadata_sanitizer.opc import SanitizationError, SecurityViolationError
from vdr_ooxml_metadata_sanitizer.sanitizer import inspect_bytes, sanitize_bytes
from vdr_ooxml_metadata_sanitizer.storage import CertificateVault
from vdr_ooxml_metadata_sanitizer.ui import CSP_HEADER, UI_CSS, UI_HTML, UI_JS


class LicenseVerifyRequest(BaseModel):
    """Request payload for /v1/license/verify."""

    license_key: str


class McpRequest(BaseModel):
    """JSON-RPC 2.0 request envelope for /mcp."""

    jsonrpc: str = "2.0"
    id: int | str | None = None
    method: str
    params: dict[str, Any] = {}


def is_valid_license_key(key: str) -> bool:
    """Validate an offline or live commercial license key."""
    cleaned = key.strip()
    if cleaned.startswith("vdr_sanitizer_offline_") and len(cleaned) > 24:
        return True
    return cleaned.startswith("vdr_live_") and len(cleaned) > 16


def build_demo_leaky_xlsx() -> bytes:
    """Generate a self-contained sample leaky M&A .xlsx workbook for the Web UI demo."""
    entries: dict[str, str] = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/worksheets/sheet2.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/xl/comments1.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/>'
            '<Override PartName="/docProps/core.xml" '
            'ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
            "</Types>"
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/>'
            '<Relationship Id="rId2" '
            'Type="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'Target="docProps/core.xml"/>'
            "</Relationships>"
        ),
        "xl/workbook.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            "<sheets>"
            '<sheet name="PublicSummary" sheetId="1" r:id="rId1"/>'
            '<sheet name="BoardCapTable" sheetId="2" state="veryHidden" r:id="rId2"/>'
            "</sheets>"
            "</workbook>"
        ),
        "xl/_rels/workbook.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            'Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            'Target="worksheets/sheet2.xml"/>'
            "</Relationships>"
        ),
        "xl/worksheets/sheet1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1"><v>42500000</v></c></row></sheetData>'
            "</worksheet>"
        ),
        "xl/worksheets/sheet2.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Confidential Exec Comp</t></is></c></row>'
            "</sheetData></worksheet>"
        ),
        "xl/comments1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<authors><author>Deal Analyst</author></authors>"
            '<commentList><comment ref="A1" authorId="0"><text><t>Do not disclose haircut</t></text></comment>'
            "</commentList></comments>"
        ),
        "docProps/core.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<dc:creator>Deal Analyst</dc:creator>"
            "</cp:coreProperties>"
        ),
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, text in entries.items():
            zf.writestr(name, text.encode())
    return buf.getvalue()


def _require_license_if_enforced(license_header: str | None) -> None:
    if os.environ.get("VDR_SANITIZER_ENFORCE_LICENSE", "0") == "1" and (
        not license_header or not is_valid_license_key(license_header)
    ):
        raise HTTPException(status_code=402, detail="Valid X-Vdr-Sanitizer-License header required")


def create_app(db_path: Path | str | None = None) -> FastAPI:
    """Create the configured FastAPI application."""
    vault = CertificateVault(db_path or Path.home() / ".vdr_ooxml_sanitizer" / "certificates.db")
    app = FastAPI(title="VDR OOXML Metadata Sanitizer", version="1.0.0")

    @app.get("/", response_class=HTMLResponse)
    def get_ui() -> Response:
        return HTMLResponse(
            content=UI_HTML,
            headers={"Content-Security-Policy": CSP_HEADER, "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/ui.css")
    def get_css() -> Response:
        return Response(
            content=UI_CSS,
            media_type="text/css",
            headers={"Content-Security-Policy": CSP_HEADER, "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/ui.js")
    def get_js() -> Response:
        return Response(
            content=UI_JS,
            media_type="application/javascript",
            headers={"Content-Security-Policy": CSP_HEADER, "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": "1.0.0"}

    @app.get("/v1/demo/leaky-xlsx")
    def demo_leaky_xlsx() -> Response:
        return Response(
            content=build_demo_leaky_xlsx(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": 'attachment; filename="sample_leaky_ma_model.xlsx"'},
        )

    @app.post("/v1/inspect")
    async def api_inspect(
        file: UploadFile = File(...),  # noqa: B008
        x_vdr_sanitizer_license: str | None = Header(default=None),
    ) -> JSONResponse:
        _require_license_if_enforced(x_vdr_sanitizer_license)
        raw = await file.read()
        try:
            report = inspect_bytes(raw, filename=file.filename or "upload.xlsx")
        except (SecurityViolationError, SanitizationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(content=report.model_dump(mode="json"))

    @app.post("/v1/sanitize")
    async def api_sanitize(
        file: UploadFile = File(...),  # noqa: B008
        x_vdr_sanitizer_license: str | None = Header(default=None),
    ) -> Response:
        _require_license_if_enforced(x_vdr_sanitizer_license)
        raw = await file.read()
        filename = file.filename or "upload.xlsx"
        try:
            out_bytes, cert = sanitize_bytes(raw, filename=filename)
        except (SecurityViolationError, SanitizationError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        vault.record(cert)
        p = Path(filename)
        out_name = f"{p.stem}.sanitized{p.suffix or '.xlsx'}"
        return Response(
            content=out_bytes,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{out_name}"',
                "X-Vdr-Input-Sha256": cert.input_sha256,
                "X-Vdr-Output-Sha256": cert.output_sha256,
                "X-Vdr-Certificate-Id": cert.certificate_id,
                "X-Vdr-Findings-Count": str(cert.total_findings),
            },
        )

    @app.post("/v1/license/verify")
    def verify_license(payload: LicenseVerifyRequest) -> dict[str, Any]:
        valid = is_valid_license_key(payload.license_key)
        tier = "offline" if payload.license_key.startswith("vdr_sanitizer_offline_") else "commercial"
        return {"valid": valid, "tier": tier if valid else "unlicensed"}

    @app.post("/v1/webhooks/mor")
    async def paddle_webhook(
        request: Request,
        paddle_signature: str | None = Header(default=None, alias="Paddle-Signature"),
    ) -> dict[str, Any]:
        secret = os.environ.get("VDR_PADDLE_WEBHOOK_SECRET", "")
        raw_body = await request.body()
        if not secret or not paddle_signature:
            raise HTTPException(status_code=401, detail="Missing webhook secret or Paddle-Signature")
        parts = dict(item.split("=", 1) for item in paddle_signature.split(";") if "=" in item)
        h1 = parts.get("h1", "")
        expected = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(h1, expected):
            raise HTTPException(status_code=401, detail="Invalid Paddle-Signature")
        return {"verified": True}

    @app.post("/mcp")
    def mcp_rpc(req: McpRequest) -> dict[str, Any]:
        if req.method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req.id,
                "result": {
                    "tools": [
                        {
                            "name": "inspect_ooxml",
                            "description": "Inspect base64-encoded OOXML (.xlsx/.docx/.pptx) for leaks.",
                        },
                        {
                            "name": "sanitize_ooxml",
                            "description": "Sanitize base64-encoded OOXML and return SHA-256 certificate.",
                        },
                    ]
                },
            }
        if req.method == "tools/call":
            name = req.params.get("name")
            args = req.params.get("arguments", {})
            raw = base64.b64decode(args.get("content_base64", ""))
            filename = str(args.get("filename", "document.xlsx"))
            if name == "inspect_ooxml":
                report = inspect_bytes(raw, filename=filename)
                return {"jsonrpc": "2.0", "id": req.id, "result": report.model_dump(mode="json")}
            if name == "sanitize_ooxml":
                out_bytes, cert = sanitize_bytes(raw, filename=filename)
                vault.record(cert)
                return {
                    "jsonrpc": "2.0",
                    "id": req.id,
                    "result": {
                        "certificate": cert.model_dump(mode="json"),
                        "sanitized_base64": base64.b64encode(out_bytes).decode("ascii"),
                    },
                }
        return {"jsonrpc": "2.0", "id": req.id, "error": {"code": -32601, "message": "Method not found"}}

    return app
