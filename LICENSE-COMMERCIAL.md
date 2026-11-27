# Commercial License & Service Level Agreement (Common Paper SLA v1.0)

This Commercial License applies to organizations with **200 or more employees** or enterprises requiring SLA-backed Virtual Data Room (VDR) pre-upload sanitization, WORM audit vaults, and offline air-gapped license tokens.

## 1. Tiers & Pricing
- **Seed / Open-Source Tier (`$0/mo`):** Free under `Apache-2.0` for teams and organizations with `< 200` employees (`VDR_SANITIZER_ENFORCE_LICENSE=0`).
- **Enterprise VDR Tier (`$199.00/mo` per deployment):** Commercial license key (`X-Vdr-Sanitizer-License` header when `VDR_SANITIZER_ENFORCE_LICENSE=1`), offline signed tokens (`vdr_sanitizer_offline_...`), Paddle Merchant-of-Record billing webhook verification (`HMAC-SHA256`), and Common Paper SLA v1.0 coverage.

## 2. Common Paper Standard SLA v1.0 Summary
- **Target Availability:** 99.9% monthly uptime for hosted or managed deployments.
- **Incident Response:** P1 (Critical security/data-path failure): 1 hour; P2 (Degraded sanitization): 4 hours.
- **Zero-Retention Guarantee:** Uploaded OOXML documents are processed strictly in memory; only cryptographic `SHA-256` `SanitizationCertificate` records are persisted to the WORM SQLite WAL vault.

## 3. Offline Air-Gapped Verification
Air-gapped deal rooms can verify license keys offline using `vdr-ooxml-sanitizer verify-license <key>` or `POST /v1/license/verify` without outbound network calls.
