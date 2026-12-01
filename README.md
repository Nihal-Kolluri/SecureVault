# SecureVault

SecureVault is an encrypted digital vault application engineered with defense-in-depth security controls, two-tier envelope encryption, real-time session revocation, role-based access control, and a tamper-evident SHA-256 hash-chained audit ledger.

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
| **Phase 10** | Documentation & Release | `phase-10-docs-release` | ✅ Completed | [`v1.0.0`](https://github.com/Nihal-Kolluri/SecureVault/releases/tag/v1.0.0) |

## Documentation & Security Artifacts

- **[System Architecture & Diagrams](docs/architecture.md):** Layered request lifecycle, trust boundaries, and streaming encryption sequence diagrams.
- **[STRIDE Threat Model](docs/threat-model.md):** Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege analysis mapped to controls and tests.
- **[Key Management Guide](docs/key-management.md):** KEK/DEK envelope encryption, AES-256-GCM AAD binding, Argon2id parameters, and zero-downtime key rotation.
- **[Architecture & Security Decisions Log](docs/decisions-log.md):** Rationale and tradeoffs for persistence, crypto, auth, anti-spoofing, audit redaction, and dependencies (`ADR-001`–`ADR-007`).
- **[Security Report Summary](security/SECURITY-REPORT.md):** Consolidated Red Team / Blue Team remediation report (`100 / 100 HARDENED`), `npm test` (70/70), and `npm audit` disposition.
- **[Red Team Findings (`security/findings/`)](security/findings/):** Individual findings (`SV-RT-01` through `SV-RT-06`) with before/after verification evidence.

## Architecture & Security Controls

- **Authentication & Identity (`src/auth/`):** Argon2id password hashing (`m=19456`, `t=2`, `p=1`) with constant-path `dummyVerify()`, account lockout, 15-minute access JWTs, rotating SHA-256 refresh tokens with reuse detection, and TOTP MFA (`otplib` + QR enrollment + Argon2id recovery codes).
- **Gateway, RBAC & Rate Limiting (`src/gateway/`, `src/middleware/`):** `X-Request-Id` tracing, security headers (CSP, HSTS, `X-Frame-Options: DENY`, `nosniff`), `trustProxy: false` default anti-spoofing, per-IP rate limiters, and strict RBAC (`admin`, `manager`, `user`) + ownership/share middleware.
- **Envelope Encryption (`src/crypto/`):** Unique 256-bit DEKs per secret version and file, AES-256-GCM authenticated encryption with AAD binding (`itemId:vN` / `file:fileId:userId:filename`), and zero-downtime KEK rotation (`POST /api/vault/rotate-keys`).
- **Encrypted File Vault (`src/routes/files.js`, `src/storage/`):** Streaming AES-256-GCM file encryption into MinIO S3 (with `MemoryStorageClient` fallback), SHA-256 checksum verification, filename sanitization, executable extension blocking, sandboxed downloads, and 50 MB size limits.
- **Sessions, Audit Chain & Security Report (`src/routes/sessions.js`, `src/audit/`, `src/routes/security-report.js`):** Real-time session revocation (`sessions.is_revoked` & expiry check), recursive Zero-Secret audit scrubbing (`[REDACTED]`), monotonic SHA-256 chain verification (`GET /api/audit/verify`), and live Security Report API (`GET /api/security-report`).
- **Web UI & Screenshots (`src/public/`, `docs/screenshots/`):** Full SPA featuring Sign In, Register, MFA Setup/Verify, Security Dashboard Overview, Secrets/Versions/Sharing, Encrypted Files, Active Sessions, Audit Trail, Security Report (`docs/screenshots/phase-9/security-report.png`), and Admin Panel (`docs/screenshots/phase-7/`).

## Security & Contribution Guidelines

- **Zero Secrets Policy**: Never commit credentials, private keys, `.env` files, or production secrets to Git. Only `.env.example` is tracked.
- **Pre-commit Scanning**: Pre-commit secret scanning is enforced automatically via `.githooks/pre-commit` and `scripts/secret-scan.js`.
- **Commit Convention**: Small, atomic commits using Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`, `security:`).
- **Branching Workflow**:
  - Feature branches: `phase-N-short-name`
  - Red Team: `vulnerable` (`INTENTIONALLY VULNERABLE: DO NOT DEPLOY`, never merged into `main`)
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

### Verification & Available Scripts
```bash
# Start the server (default http://localhost:3000)
npm start

# Run the full test suite (70 tests across 8 suites)
npm test

# Run syntax verification
npm run lint

# Run secret scanner
npm run scan:secrets

# Run dependency audit
npm audit

# Capture Playwright UI screenshots
npm run screenshot
```
