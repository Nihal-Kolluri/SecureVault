# SecureVault STRIDE Threat Model

This threat model analyzes SecureVault across its authentication, authorization, cryptography, file storage, gateway, and audit boundaries, mapping threats to implemented controls and Phase 8/9 Red-Team/Blue-Team findings (`SV-RT-01` through `SV-RT-06`).

## Assets & Trust Boundaries

- **Primary Assets:** Master Key Encryption Keys (KEKs), Data Encryption Keys (DEKs), plaintext vault secrets, encrypted MinIO file payloads, user Argon2id password hashes, TOTP secrets & recovery codes, 15-minute access JWTs, refresh tokens, and the SHA-256 audit log chain.
- **Trust Boundaries:**
  1. Unauthenticated Internet/Client ➔ API Gateway (`createGatewayMiddleware`, rate limiters)
  2. Authenticated User ➔ Protected APIs (`requireAuth`, `requireRole`, `requireOwnershipOrShare`)
  3. Application Process ➔ Persistence (`SQLite`, `MinIO` / `MemoryStorageClient`)

---

## STRIDE Analysis

| Category | Threat Description | Target / Vector | Implemented Mitigation | Related Finding / Test |
| :--- | :--- | :--- | :--- | :--- |
| **S — Spoofing** | Attacker forges `X-Forwarded-For` headers to spoof IP identity and evade brute-force/rate limits. | Gateway IP extraction (`src/gateway/ip.js`) | `trustProxy` defaults to `false`; `X-Forwarded-For` is ignored unless immediate socket peer matches trusted proxy list. | `SV-RT-03` (`tests/gateway.test.js`, `tests/security-hardening.test.js`) |
| **S — Spoofing** | Attacker enumerates valid emails via login timing or error messages. | `POST /api/auth/login` (`src/auth/service.js`) | Constant-path `dummyVerify()` with Argon2id on unknown email + generic `"Invalid email or password."` error. | `tests/auth.test.js` |
| **S — Spoofing** | Stolen refresh token or revoked access JWT replayed after user logout/revocation. | `POST /api/auth/refresh`, `requireAuth` (`src/middleware/auth.js`) | Refresh token reuse revokes entire session; `requireAuth` queries `sessions.is_revoked` & `expires_at` in real time. | `SV-RT-04` (`tests/sessions-audit.test.js`, `tests/security-hardening.test.js`) |
| **T — Tampering** | Attacker or rogue DBA alters ciphertext, IV, tag, or swaps ciphertext across items (transposition). | `vault_items`, `vault_item_versions`, `vault_files` | AES-256-GCM 128-bit auth tag + AAD binding (`itemId:vN`, `file:fileId:userId:filename`) + pre-verified ciphertext streaming + SHA-256 checksums. | `tests/vault-encryption.test.js`, `tests/files-encryption.test.js` |
| **T — Tampering** | Insider modifies, deletes, or reorders rows in `audit_logs` to cover tracks. | `audit_logs` (`src/audit/audit-chain.js`) | Monotonic `sequence`, canonical `prev_hash -> entry_hash` SHA-256 chaining verified via `GET /api/audit/verify` (returns `400` on break). | `tests/sessions-audit.test.js` |
| **R — Repudiation** | Actor denies performing role changes, secret reveals, file deletions, or session revocations. | Auth, Vault, Files, Sessions, Admin routes | Every sensitive action appends a timestamped, IP-attributed, hash-chained entry via `recordAudit()`. | `tests/sessions-audit.test.js` |
| **I — Information Disclosure** | Cross-user IDOR exposes another user's decrypted secret or wrapped DEK metadata. | `GET /api/vault/items/:id` (`src/routes/vault.js`) | `requireOwnershipOrShare('read')` enforces owner/share check; response strips `encrypted_dek`, `dek_iv`, `dek_tag`, `ciphertext`, `iv`, `tag`. | `SV-RT-01` (`tests/rbac.test.js`, `tests/security-hardening.test.js`) |
| **I — Information Disclosure** | Plaintext passwords/secrets written to `audit_logs` and exposed to low-privileged users. | `src/audit/audit-chain.js`, `src/routes/audit.js` | `sanitizeDetails()` recursively scrubs sensitive keys (`[REDACTED]`); `GET /api/audit` restricts non-admins to `req.user.id`. | `SV-RT-06` (`tests/security-hardening.test.js`) |
| **D — Denial of Service** | Unbounded login attempts, API flooding, or oversized multipart file uploads exhaust CPU/storage. | `/api/auth`, `/api/*`, `POST /api/files/upload` | Per-IP rate limiters (`429 Retry-After`), Argon2id per-account lockout (`MAX_FAILED_ATTEMPTS = 5`), Busboy + streaming `MAX_FILE_SIZE_BYTES` (`50 MB`, `413`). | `SV-RT-03` (`tests/gateway.test.js`, `tests/files-encryption.test.js`) |
| **E — Elevation of Privilege** | Unauthenticated user registers with `{"role":"admin"}` or standard user calls admin endpoints. | `POST /api/auth/register`, `/api/admin/*` | Self-registration rejects `role !== 'user'` with `403` and forces `'user'`; `/api/admin/*` requires `requireRole(ROLES.ADMIN)`. | `SV-RT-02` (`tests/rbac.test.js`, `tests/security-hardening.test.js`) |
| **E — Elevation of Privilege** | Attacker uploads executable scripts (`.sh`, `.exe`, `.svg`) or path traversal filenames (`../../`). | `POST /api/files/upload`, `GET /api/files/:id/download` | `sanitizeFilename()` strips traversal/quotes/trailing dots; `isDisallowedExtension()` blocks executables; download sets `sandbox` CSP + `nosniff`. | `SV-RT-05` (`tests/files-encryption.test.js`, `tests/security-hardening.test.js`) |

## Residual Risks & Operational Assumptions

- **Development Fallback Secrets:** `JWT_SECRET` and `KEK_V1` fall back to development defaults if unset in `process.env`; production deployments **must** supply cryptographically random 256-bit secrets via environment/KMS.
- **In-Memory Fallbacks:** When `REDIS_URL` is omitted, `MemoryRedis` handles rate limiting per process; horizontal multi-instance deployments must configure shared Redis.
- **Transitive Dependency Risk (`minio@8.0.7`):** `npm audit` flags transitive advisories in `minio` (`decode-uri-component`, `stream-json`). Direct upload inputs are already validated/sanitized before storage calls; monitor upstream `minio` releases for non-breaking upgrades.
