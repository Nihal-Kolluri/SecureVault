# SecureVault System Architecture

## Overview

SecureVault is a layered Node.js / Express digital vault engineered around defense-in-depth, envelope encryption, real-time session revocation, and tamper-evident audit logging.

```mermaid
flowchart TB
  Client["Web Browser / API Client"]
  Gateway["Gateway Middleware<br/>Request ID • Security Headers • IP Anti-Spoofing"]
  RateLimiter["Rate Limiter<br/>Redis / MemoryRedis Sliding Counters"]
  AuthMW["Auth & RBAC Middleware<br/>15m JWT • sessions.is_revoked • Role & Ownership Checks"]

  subgraph Routes["API Route Modules (src/routes/)"]
    RAuth["/api/auth<br/>Register, Login, MFA, Refresh, Logout"]
    RVault["/api/vault<br/>Secrets CRUD, Versioning, Sharing, KEK Rotation"]
    RFiles["/api/files<br/>Streaming Upload, Verify, Download, Delete"]
    RSess["/api/sessions<br/>Device List, Revoke, Revoke-Others"]
    RAudit["/api/audit<br/>Filtered Query & Chain Verification"]
    RAdmin["/api/admin<br/>User Directory, Role Assignment, Stats"]
    RSec["/api/security-report<br/>Hardening Posture & Findings Ledger"]
  end

  subgraph Core["Security & Crypto Services"]
    Crypto["Envelope & Stream Crypto<br/>AES-256-GCM • Versioned KEKs • 256-bit DEKs"]
    Audit["Hash-Chained Audit Engine<br/>SHA-256 Chain • Recursive Zero-Secret Scrubbing"]
    MFA["Identity & MFA<br/>Argon2id • TOTP (otplib) • Recovery Codes"]
  end

  subgraph Storage["Persistence Layer"]
    SQLite[("SQLite (WAL)<br/>users, sessions, vault_items,<br/>vault_item_versions, item_shares,<br/>vault_files, audit_logs")]
    MinIO[("MinIO S3 / MemoryStorageClient<br/>Encrypted File Blobs (.enc)")]
  end

  Client --> Gateway --> RateLimiter --> AuthMW
  AuthMW --> Routes
  Routes --> Core
  Crypto --> SQLite
  Crypto --> MinIO
  MFA --> SQLite
  Audit --> SQLite
```

## Request Lifecycle & Trust Boundaries

1. **Boundary 1 — Public Network ➔ Gateway (`src/gateway/gateway.js`, `src/gateway/ip.js`):**
   - Assigns or preserves `X-Request-Id` (`< 128` chars) for end-to-end traceability.
   - Extracts client IP with `trustProxy: false` by default, ignoring spoofed `X-Forwarded-For` headers unless an explicit trusted proxy allowlist is configured.
   - Injects strict HTTP response headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security`, `Content-Security-Policy`, `Referrer-Policy`, `Permissions-Policy`).
2. **Boundary 2 — Rate Limiter (`src/gateway/rate-limiter.js`):**
   - Applies separate per-IP buckets for `/api/auth` (`15` req/min default in non-test environments) and `/api/*` (`120` req/min).
   - Emits `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` on `429`.
3. **Boundary 3 — Authentication & Session Verification (`src/middleware/auth.js`):**
   - Verifies 15-minute HMAC-signed access JWT from `Authorization: Bearer` header or `httpOnly` cookie.
   - Performs a live check against `sessions` (`is_revoked === 0` and `expires_at > now`) so revoked sessions are invalidated immediately.
4. **Boundary 4 — Authorization (`src/gateway/rbac.js`, `src/gateway/ownership.js`):**
   - Admin routes require `ROLES.ADMIN` (`src/routes/admin.js`).
   - Vault items validate resource IDs and enforce owner or explicit `item_shares` (`read` / `write`) permission (`requireOwnershipOrShare`).
5. **Boundary 5 — Encryption & Storage (`src/crypto/`, `src/storage/`):**
   - Secrets and file streams are encrypted with unique 256-bit DEKs via AES-256-GCM before touching SQLite or MinIO.
   - All security-relevant operations append a scrubbed, SHA-256 hash-chained entry to `audit_logs`.

## Streaming File Encryption Flow

```mermaid
sequenceDiagram
  participant Client
  participant FilesRoute as POST /api/files/upload
  participant Pipe as FileEncryptionPipeline
  participant MinIO as MinIO / MemoryStorage
  participant DB as SQLite (vault_files)

  Client->>FilesRoute: multipart/form-data (stream)
  FilesRoute->>FilesRoute: sanitizeFilename() + isDisallowedExtension()
  FilesRoute->>Pipe: Pipe stream (256-bit DEK, 96-bit IV, AAD)
  Pipe->>Pipe: Enforce 50MB limit + update SHA-256 + AES-256-GCM
  Pipe->>MinIO: Stream ciphertext chunks (.enc)
  Pipe-->>FilesRoute: Final authTag + sha256Checksum
  FilesRoute->>FilesRoute: Verify client checksum (if provided)
  FilesRoute->>DB: Store wrapped DEK, IV, tag, checksum, storage_key
  FilesRoute-->>Client: 201 Created (file metadata)
```
