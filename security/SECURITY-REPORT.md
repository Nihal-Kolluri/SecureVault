# SecureVault Security Report Summary

- **Assessment Scope:** SecureVault v0.8.0–v0.9.0 (`vulnerable` isolated Red-Team branch ➔ `phase-9-hardening` Blue-Team branch ➔ `main`)
- **Overall Posture Score:** **100 / 100 (`HARDENED`)**
- **UI View:** Available live inside the application under the **Security Report** tab (`GET /api/security-report` and `/?view=security-report`, captured in [`docs/screenshots/phase-9/security-report.png`](../docs/screenshots/phase-9/security-report.png)).

---

## Red Team vs. Blue Team Findings Summary

All 6 findings identified during Phase 8 local Red-Team testing were fixed with one atomic commit each, verified by dedicated regression tests in [`tests/security-hardening.test.js`](../tests/security-hardening.test.js), and re-attacked to confirm remediation.

| ID | Severity (CVSS) | Vulnerability | Fix Commit | Before (Vulnerable) | After (Hardened) | Details |
| :--- | :---: | :--- | :---: | :--- | :--- | :--- |
| `SV-RT-01` | Critical (9.1) | BOLA / IDOR on `GET /api/vault/items/:id` | `a0148e7` | Unrelated user decrypted victim secret (`200 OK`) | `403 Access denied`; wrapped DEK blobs stripped | [`01-broken-object-level-authorization-idor.md`](findings/01-broken-object-level-authorization-idor.md) |
| `SV-RT-02` | Critical (9.8) | Privilege Escalation via Role Mass Assignment | `9ede3ee` | `POST /api/auth/register` with `role: "admin"` succeeded (`200 OK` on `/api/admin/*`) | `403 Forbidden` on privileged role; forced `'user'` | [`02-privilege-escalation-mass-assignment.md`](findings/02-privilege-escalation-mass-assignment.md) |
| `SV-RT-03` | High (7.5) | Rate-Limit Bypass via `X-Forwarded-For` Spoofing | `51e87a1` | 10 rotated `X-Forwarded-For` logins bypassed `AUTH_RATE_LIMIT=5` (`0` HTTP `429`) | `trustProxy: false` default; requests 6+ return `429` | [`03-rate-limit-bypass-ip-spoofing.md`](findings/03-rate-limit-bypass-ip-spoofing.md) |
| `SV-RT-04` | High (7.4) | Revoked Session Access JWT Replay | `73906c5` | Revoked session JWT still accessed `/api/vault/items` (`200 OK`) | Immediate `401 SESSION_REVOKED` check in `requireAuth` | [`04-revoked-session-jwt-replay.md`](findings/04-revoked-session-jwt-replay.md) |
| `SV-RT-05` | Medium-High (6.8) | Unrestricted Executable Upload & Raw Filename Header | `ed66922` | `evil-payload.sh` uploaded (`201`) and reflected raw in `Content-Disposition` | `400` on `.sh`/`.exe`/trailing-dot; `sandbox` CSP download | [`05-unrestricted-executable-file-upload.md`](findings/05-unrestricted-executable-file-upload.md) |
| `SV-RT-06` | High (8.2) | Audit Log Plaintext Secret Leakage & Cross-User Exposure | `fd8acc5` | Standard user queried victim failed logins & plaintext `attemptedPassword` | Recursive `[REDACTED]` scrubbing; non-admin scoped to own `actorId` | [`06-audit-log-secret-leakage-cross-user-exposure.md`](findings/06-audit-log-secret-leakage-cross-user-exposure.md) |

---

## Automated Test & Static Check Results

- **Test Suite (`npm test`):** **70 / 70 passing** across 8 test files (`tests/*.test.js`), covering Argon2id, JWT/refresh rotation & reuse detection, TOTP MFA, RBAC & ownership, envelope encryption & KEK rotation, streaming file crypto, hash-chained audit verification, and all 6 Phase 9 hardening regressions + Security Report API.
- **Syntax Check (`npm run lint`):** Passed (`node --check`).
- **Pre-Commit Secret Scan (`npm run scan:secrets`):** Passed (zero leaked secrets or `.env` files).

---

## Dependency Audit (`npm audit`)

- **Pre-fix scan:** 7 vulnerabilities (`0` critical, `4` high, `2` moderate, `1` low).
- **Safe `npm audit fix` applied:** Resolved `body-parser`, `qs`, and `fast-xml-parser` (`6` packages updated).
- **Remaining advisories (4 total: `0` critical, `3` high, `1` moderate, `0` low):**
  - `minio@8.0.7` (direct) ➔ transitive `query-string` ➔ `decode-uri-component` (`<=0.5.0`, High) & `stream-json` (`<=3.5.0`, Moderate).
  - *Mitigation / Disposition:* `npm audit`'s automated suggestion (`minio@7.1.3`) is a breaking major downgrade. Retained `minio@8.0.7` per [ADR-007](../docs/decisions-log.md#adr-007-retain-minio807-rather-than-downgrading-to-713); input filenames and multipart streams are sanitized and size-bounded prior to object storage interaction.
