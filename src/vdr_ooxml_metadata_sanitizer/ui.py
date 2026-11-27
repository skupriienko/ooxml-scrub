"""Zero-build strict-CSP semantic HTML5 Web UI for VDR OOXML Metadata Sanitizer."""

from __future__ import annotations

CSP_HEADER = (
    "default-src 'self'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)

UI_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>VDR OOXML Metadata Sanitizer</title>
  <link rel="stylesheet" href="/ui.css">
</head>
<body>
  <header class="site-header">
    <div class="container header-inner">
      <div>
        <h1>VDR OOXML Metadata Sanitizer</h1>
        <p class="subtitle">ECMA-376 / ISO/IEC 29500-1..4:2016 Pre-Upload Deal Room Cleaner</p>
      </div>
      <span class="badge">Zero-Retention &bull; SHA-256 Certified</span>
    </div>
  </header>

  <main class="container main-grid">
    <section class="card" aria-labelledby="upload-heading">
      <h2 id="upload-heading">1. Select or Drop OOXML Document</h2>
      <p class="muted">Supports <code>.xlsx</code>, <code>.docx</code>, and <code>.pptx</code>. Source files are never overwritten.</p>

      <div id="drop-zone" class="drop-zone" tabindex="0" role="button" aria-label="Drop OOXML file here or click to browse">
        <p id="drop-label">Drag and drop your <strong>.xlsx</strong>, <strong>.docx</strong>, or <strong>.pptx</strong> file here, or click to select.</p>
        <input id="file-input" type="file" accept=".xlsx,.docx,.pptx" class="sr-only">
      </div>

      <div class="actions-row">
        <button id="inspect-btn" type="button" class="btn btn-primary" disabled>Inspect Leaks</button>
        <button id="sanitize-btn" type="button" class="btn btn-accent" disabled>Sanitize &amp; Download Clean File</button>
      </div>

      <div class="demo-row">
        <button id="demo-inspect-btn" type="button" class="btn btn-secondary">Inspect Sample Leaky Model</button>
        <a href="/v1/demo/leaky-xlsx" class="btn btn-link">Download Sample Leaky M&amp;A Model (.xlsx)</a>
      </div>
    </section>

    <section class="card" aria-labelledby="report-heading">
      <h2 id="report-heading">2. Leak Audit &amp; SHA-256 Certificate</h2>
      <div id="status-banner" class="status-banner" role="status" aria-live="polite">
        Ready. Upload a file or click "Inspect Sample Leaky Model" to preview detection.
      </div>
      <dl id="cert-meta" class="cert-meta hidden">
        <div><dt>Filename</dt><dd id="meta-filename"></dd></div>
        <div><dt>Input SHA-256</dt><dd id="meta-in-sha" class="mono"></dd></div>
        <div><dt>Output SHA-256</dt><dd id="meta-out-sha" class="mono"></dd></div>
        <div><dt>Total Leaks</dt><dd id="meta-count"></dd></div>
      </dl>
      <div id="findings-container" class="findings-list"></div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="container">
      <p>Standards: ECMA-376 5th Ed. &bull; ISO/IEC 29500-2 OPC &bull; Zip-Slip, ZIP Bomb &amp; XXE Protected</p>
    </div>
  </footer>
  <script src="/ui.js" defer></script>
</body>
</html>
"""

UI_CSS = """:root {
  --bg: #f4f6f9;
  --surface: #ffffff;
  --text: #111827;
  --muted: #4b5563;
  --border: #d1d5db;
  --primary: #1d4ed8;
  --primary-hover: #1e40af;
  --accent: #047857;
  --accent-hover: #065f46;
  --danger: #b91c1c;
  --warning: #b45309;
  --radius: 10px;
}

* { box-sizing: border-box; }

body {
  margin: 0;
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}

.container {
  max-width: 1120px;
  margin: 0 auto;
  padding: 0 1.25rem;
}

.site-header {
  background: #0f172a;
  color: #f9fafb;
  padding: 1.25rem 0;
}

.header-inner {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
}

.site-header h1 { margin: 0; font-size: 1.4rem; }
.subtitle { margin: 0.25rem 0 0; color: #cbd5e1; font-size: 0.9rem; }

.badge {
  background: #1e293b;
  border: 1px solid #334155;
  color: #e2e8f0;
  padding: 0.35rem 0.75rem;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 600;
}

.main-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: 1.25rem;
  padding: 1.5rem 1.25rem;
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 1.25rem;
  box-shadow: 0 1px 3px rgba(0, 0, 0, 0.06);
}

.card h2 { margin-top: 0; font-size: 1.15rem; }
.muted { color: var(--muted); font-size: 0.9rem; }

.drop-zone {
  border: 2px dashed #94a3b8;
  border-radius: var(--radius);
  padding: 1.75rem 1rem;
  text-align: center;
  cursor: pointer;
  background: #f8fafc;
  margin: 1rem 0;
}

.drop-zone.drag-over { border-color: var(--primary); background: #eff6ff; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0, 0, 0, 0); }

.actions-row, .demo-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  margin-top: 0.75rem;
}

.btn {
  display: inline-block;
  border: 1px solid transparent;
  border-radius: 8px;
  padding: 0.6rem 1rem;
  font-size: 0.9rem;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
}

.btn:disabled { opacity: 0.5; cursor: not-allowed; }
.btn-primary { background: var(--primary); color: #ffffff; }
.btn-primary:hover:not(:disabled) { background: var(--primary-hover); }
.btn-accent { background: var(--accent); color: #ffffff; }
.btn-accent:hover:not(:disabled) { background: var(--accent-hover); }
.btn-secondary { background: #e5e7eb; color: #111827; }
.btn-link { background: transparent; color: var(--primary); border-color: var(--border); }

.status-banner {
  background: #f1f5f9;
  border-left: 4px solid var(--primary);
  padding: 0.75rem;
  border-radius: 6px;
  font-size: 0.9rem;
}

.cert-meta {
  display: grid;
  grid-template-columns: 1fr;
  gap: 0.5rem;
  background: #f8fafc;
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 0.75rem;
  margin: 1rem 0;
}

.cert-meta dt { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; }
.cert-meta dd { margin: 0; font-size: 0.85rem; word-break: break-all; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.hidden { display: none; }

.findings-list { display: flex; flex-direction: column; gap: 0.6rem; margin-top: 1rem; }

.finding-item {
  border: 1px solid var(--border);
  border-left: 4px solid var(--warning);
  border-radius: 6px;
  padding: 0.65rem 0.75rem;
}

.finding-item.sev-critical { border-left-color: var(--danger); }
.finding-title { font-weight: 600; font-size: 0.9rem; }
.finding-part { font-size: 0.8rem; color: var(--muted); }

.site-footer {
  text-align: center;
  color: var(--muted);
  font-size: 0.85rem;
  padding: 1rem 0 2rem;
}
"""

UI_JS = r"""(function () {
  "use strict";
  const dropZone = document.getElementById("drop-zone");
  const dropLabel = document.getElementById("drop-label");
  const fileInput = document.getElementById("file-input");
  const inspectBtn = document.getElementById("inspect-btn");
  const sanitizeBtn = document.getElementById("sanitize-btn");
  const demoInspectBtn = document.getElementById("demo-inspect-btn");
  const statusBanner = document.getElementById("status-banner");
  const certMeta = document.getElementById("cert-meta");
  const findingsContainer = document.getElementById("findings-container");

  let selectedFile = null;

  function setSelectedFile(file) {
    selectedFile = file;
    dropLabel.textContent = "Selected: " + file.name + " (" + file.size + " bytes)";
    inspectBtn.disabled = false;
    sanitizeBtn.disabled = false;
  }

  function clearFindings() {
    while (findingsContainer.firstChild) {
      findingsContainer.removeChild(findingsContainer.firstChild);
    }
  }

  function renderFindings(report, outputSha) {
    clearFindings();
    certMeta.classList.remove("hidden");
    document.getElementById("meta-filename").textContent = report.filename || "";
    document.getElementById("meta-in-sha").textContent = report.input_sha256 || "";
    document.getElementById("meta-out-sha").textContent = outputSha || "Pending sanitization";
    document.getElementById("meta-count").textContent = String(report.total_findings || 0);

    (report.findings || []).forEach(function (item) {
      const card = document.createElement("div");
      card.className = "finding-item sev-" + (item.severity || "medium");

      const title = document.createElement("div");
      title.className = "finding-title";
      title.textContent = "[" + item.rule_id + "] " + item.summary;

      const part = document.createElement("div");
      part.className = "finding-part mono";
      part.textContent = "Part: " + item.part_path + " | Risk prevented: " + item.risk_prevented;

      card.appendChild(title);
      card.appendChild(part);
      findingsContainer.appendChild(card);
    });
  }

  async function inspectSelected() {
    if (!selectedFile) return;
    statusBanner.textContent = "Inspecting " + selectedFile.name + "...";
    const fd = new FormData();
    fd.append("file", selectedFile);
    const res = await fetch("/v1/inspect", { method: "POST", body: fd });
    if (!res.ok) {
      statusBanner.textContent = "Inspection failed: HTTP " + res.status;
      return;
    }
    const report = await res.json();
    statusBanner.textContent = "Inspection complete: " + report.total_findings + " leaks detected.";
    renderFindings(report, null);
  }

  async function sanitizeSelected() {
    if (!selectedFile) return;
    statusBanner.textContent = "Sanitizing " + selectedFile.name + "...";
    const fd = new FormData();
    fd.append("file", selectedFile);
    const res = await fetch("/v1/sanitize", { method: "POST", body: fd });
    if (!res.ok) {
      statusBanner.textContent = "Sanitization failed: HTTP " + res.status;
      return;
    }
    const blob = await res.blob();
    const inSha = res.headers.get("X-Vdr-Input-Sha256") || "";
    const outSha = res.headers.get("X-Vdr-Output-Sha256") || "";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = selectedFile.name.replace(/(\.[^.]+)$/, ".sanitized$1");
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    statusBanner.textContent = "Sanitized file downloaded. Output SHA-256: " + outSha;
    document.getElementById("meta-in-sha").textContent = inSha;
    document.getElementById("meta-out-sha").textContent = outSha;
  }

  dropZone.addEventListener("click", function () { fileInput.click(); });
  fileInput.addEventListener("change", function () {
    if (fileInput.files && fileInput.files[0]) setSelectedFile(fileInput.files[0]);
  });
  dropZone.addEventListener("dragover", function (e) { e.preventDefault(); dropZone.classList.add("drag-over"); });
  dropZone.addEventListener("dragleave", function () { dropZone.classList.remove("drag-over"); });
  dropZone.addEventListener("drop", function (e) {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      setSelectedFile(e.dataTransfer.files[0]);
    }
  });

  inspectBtn.addEventListener("click", inspectSelected);
  sanitizeBtn.addEventListener("click", sanitizeSelected);
  demoInspectBtn.addEventListener("click", async function () {
    statusBanner.textContent = "Loading sample leaky M&A model...";
    const res = await fetch("/v1/demo/leaky-xlsx");
    const blob = await res.blob();
    const demoFile = new File([blob], "sample_leaky_ma_model.xlsx", { type: "application/octet-stream" });
    setSelectedFile(demoFile);
    await inspectSelected();
  });
})();
"""
