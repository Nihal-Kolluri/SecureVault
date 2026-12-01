# SecureVault

SecureVault is an encrypted digital vault application designed with defense-in-depth security controls, envelope encryption, role-based access control, active session management, and a tamper-evident hash-chained audit ledger.

## Phase Progress Checklist

| Phase | Name | Branch | Status | Release Tag |
| :---: | :--- | :--- | :---: | :---: |
| **Phase 0** | Project Setup & Scaffold | `main` | ✅ Completed | [`v0.0.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.0.0) |
| **Phase 1** | Authentication & Identity | `phase-1-auth` | ✅ Completed | [`v0.1.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.1.0) |
| **Phase 2** | Multi-Factor Authentication (MFA) | `phase-2-mfa` | ✅ Completed | [`v0.2.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.2.0) |
| **Phase 3** | Gateway, RBAC & Rate Limiting | `phase-3-gateway-rbac` | ✅ Completed | [`v0.3.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.3.0) |
| **Phase 4** | Encryption & Vault | `phase-4-encryption-vault` | ✅ Completed | [`v0.4.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.4.0) |
| **Phase 5** | Encrypted Files & MinIO Storage | `phase-5-files` | ✅ Completed | [`v0.5.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.5.0) |
| **Phase 6** | Sessions & Hash-Chained Audit Trail | `phase-6-sessions-audit` | ✅ Completed | [`v0.6.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.6.0) |
| **Phase 7** | Dashboard, Admin & Full Polish | `phase-7-dashboard-admin-polish` | ✅ Completed | [`v0.7.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.7.0) |
| **Phase 8** | Red Team Vulnerability Assessment | `vulnerable` (isolated) / `phase-8-red-team-findings` | ✅ Completed | [`v0.8.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.8.0) |
| **Phase 9** | Blue Team Hardening & Verification | `phase-9-hardening` | ✅ Completed | [`v0.9.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v0.9.0) |
| **Phase 10** | Deployment & Infrastructure | `phase-10-infra` | ⏳ Pending | - |

## Architecture & Security Controls

- **Authentication & Identity (`src/auth/`):** Argon2id password hashing, account lockout tracking, 15-minute JWT access tokens, rotating SHA-256 hashed refresh tokens with reuse detection, and TOTP MFA (`otplib` + QR enrollment + one-time recovery codes).
- **Gateway, RBAC & Rate Limiting (`src/gateway/`, `src/middleware/`):** Request ID tracing, security response headers (CSP, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`), IP anti-spoofing (`trustProxy`), Redis/in-memory rate limiting, and role (`admin`, `manager`, `user`) + resource ownership/share enforcement.
- **Envelope Encryption (`src/crypto/envelope.js`, `src/crypto/key-manager.js`):** Per-item 256-bit DEKs encrypting secrets with AES-256-GCM and AAD (`itemId:vN`), wrapped under versioned KEKs with zero-downtime key rotation (`POST /api/vault/rotate-keys`) and versioned history.
- **Encrypted File Vault (`src/crypto/stream-crypto.js`, `src/storage/minio.js`, `src/routes/files.js`):** Streaming AES-256-GCM file encryption/decryption into MinIO S3 (with `MemoryStorageClient` fallback), SHA-256 checksum verification, filename sanitization, executable extension blocking, and 50 MB size limits.
- **Sessions & Tamper-Evident Audit Chain (`src/routes/sessions.js`, `src/audit/`):** Live device session tracking with real-time JWT revocation (`sessions.is_revoked`), Zero-Secret audit detail redaction (`[REDACTED]`), and monotonic SHA-256 hash-chained audit verification (`GET /api/audit/verify`).
- **Dashboard & Admin Control Center (`src/public/`, `src/routes/admin.js`):** Security posture overview, key hierarchy visualization, user directory with RBAC role assignment (`PUT /api/admin/users/:id/role`), and system telemetry (`GET /api/admin/stats`).

## Red Team Findings (Phase 8)

The isolated [`vulnerable`](https://github.com/Nihal-Kolluri/SecureVault/tree/vulnerable) branch (`INTENTIONALLY VULNERABLE: DO NOT DEPLOY`) is never merged into `main`. Red-team findings assessed against local `127.0.0.1` test runs are tracked in [`security/findings/`](security/findings/):

- [`01-broken-object-level-authorization-idor.md`](security/findings/01-broken-object-level-authorization-idor.md) (`SV-RT-01`, Critical)
- [`02-privilege-escalation-mass-assignment.md`](security/findings/02-privilege-escalation-mass-assignment.md) (`SV-RT-02`, Critical)
- [`03-rate-limit-bypass-ip-spoofing.md`](security/findings/03-rate-limit-bypass-ip-spoofing.md) (`SV-RT-03`, High)
- [`04-revoked-session-jwt-replay.md`](security/findings/04-revoked-session-jwt-replay.md) (`SV-RT-04`, High)
- [`05-unrestricted-executable-file-upload.md`](security/findings/05-unrestricted-executable-file-upload.md) (`SV-RT-05`, Medium-High)
- [`06-audit-log-secret-leakage-cross-user-exposure.md`](security/findings/06-audit-log-secret-leakage-cross-user-exposure.md) (`SV-RT-06`, High)

## UI Screenshots

Automated high-DPI Playwright screenshots of all 15 UI views (Sign In, Register, MFA, Dashboard Overview, Vault Secrets/Versions/Sharing, Encrypted Files, Sessions, Audit Trail, and Admin Panel) are stored in [`docs/screenshots/phase-7/`](docs/screenshots/phase-7/).

## Security & Contribution Guidelines

- **Zero Secrets Policy**: Never commit credentials, private keys, `.env` files, or production secrets to Git. Only `.env.example` is tracked.
- **Pre-commit Scanning**: Pre-commit secret scanning is enforced automatically via `.githooks/pre-commit` and `scripts/secret-scan.js`.
- **Commit Convention**: Small, atomic commits using Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`, `security:`).
- **Branching Workflow**:
  - Feature branches: `phase-N-short-name`
  - Red Team: `vulnerable` (never merged into `main`)
  - Blue Team: `phase-9-hardening` (branched from `main`, one commit per fix referencing finding ID)

## Getting Started

### Prerequisites
- Node.js (v22+ with built-in `node:sqlite`)
- Git

### Installation
```bash
# Clone the repository
git clone https://github.com/Nihal-Kolluri/SecureVault.git
cd SecureVault

# Install dependencies
npm install

# Configure git hooks
git config core.hooksPath .githooks

# Set up environment variables
cp .env.example .env
```

### Available Scripts
```bash
# Start the server (default http://localhost:3000)
npm start

# Run the test suite (63 tests across 8 suites)
npm test

# Run syntax verification
npm run lint

# Run secret scanner
npm run scan:secrets

# Capture Playwright screenshots into docs/screenshots/phase-7/
npm run screenshot
```
