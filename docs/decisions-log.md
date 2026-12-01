# SecureVault Architecture & Security Decisions Log (ADR)

## ADR-001: SQLite (`node:sqlite`) with WAL Mode for Primary Persistence
- **Context:** Needed zero-external-service persistence that supports ACID transactions, relational foreign keys, and fast in-memory testing.
- **Decision:** Use Node's built-in `node:sqlite` (`DatabaseSync`) with `PRAGMA foreign_keys = ON` and `PRAGMA journal_mode = WAL` for file-backed databases, and `:memory:` for unit/integration tests.
- **Consequences:** Single-command test runs (`npm test`) with zero native build friction; single-node write concurrency (sufficient for single-instance deployment, replaceable with PostgreSQL for multi-node scaling).

## ADR-002: Envelope Encryption with Per-Record DEKs and Context AAD
- **Context:** Encrypting all secrets directly under a single master key prevents zero-downtime key rotation and risks cross-record ciphertext swapping.
- **Decision:** Use AES-256-GCM two-tier envelope encryption (`src/crypto/envelope.js`, `src/crypto/key-manager.js`) with unique 256-bit DEKs, 96-bit random IVs, and context AAD (`itemId:vN` for secrets, `file:fileId:userId:filename` for files).
- **Consequences:** Instant KEK rotation via DEK re-wrapping without decrypting payloads, plus cryptographic tamper and transposition detection (`ERR_CIPHERTEXT_TAMPER`, `ERR_DEK_TAMPER`).

## ADR-003: Argon2id (OWASP Parameters) + Dummy Verification
- **Context:** Password hashing must resist GPU/ASIC cracking and avoid timing side-channels that reveal whether an email is registered.
- **Decision:** Use `@node-rs/argon2` (`Algorithm.Argon2id`, `memoryCost: 19456`, `timeCost: 2`, `parallelism: 1`) and execute `dummyVerify()` on unknown-user login attempts (`src/auth/hash.js`).
- **Consequences:** Uniform response timing and generic `"Invalid email or password."` messaging for nonexistent accounts and incorrect passwords.

## ADR-004: Short-Lived JWT + Rotating Refresh Tokens + Real-Time Revocation
- **Context:** Purely stateless JWTs cannot be revoked before expiry when a user revokes a compromised device.
- **Decision:** Issue 15-minute access JWTs containing session ID (`sid`), pair with 7-day SHA-256-hashed rotating refresh tokens (with reuse detection via `consumed_tokens`), and check `sessions.is_revoked` & `expires_at` on every `requireAuth` call (`src/middleware/auth.js`).
- **Consequences:** Immediate real-time session eviction (`DELETE /api/sessions/:id` and `POST /api/sessions/revoke-others`) while retaining 15-minute token expiry hygiene.

## ADR-005: `trustProxy: false` Default for Rate Limiting & IP Attribution
- **Context:** Blindly trusting `X-Forwarded-For` allows attackers to spoof arbitrary IPs and bypass per-IP rate limiting (`SV-RT-03`).
- **Decision:** Default `trustProxy` to `false` in `createGatewayMiddleware` (`src/gateway/gateway.js`) and `getClientIp` (`src/gateway/ip.js`); inspect `X-Forwarded-For` right-to-left only when an explicit trusted proxy whitelist is configured.
- **Consequences:** Spoofed headers cannot evade `authRateLimiter` or `apiRateLimiter` in direct deployments.

## ADR-006: Append-Only SHA-256 Hash-Chained Audit Ledger with Recursive Redaction
- **Context:** Security logs must detect post-hoc tampering and must never leak plaintext credentials (`SV-RT-06`).
- **Decision:** Chain every `audit_logs` record monotonically (`sequence`, canonical `prev_hash -> entry_hash` SHA-256) and recursively scrub sensitive keys (`password`, `secret`, `token`, `key`, `dek`, `kek`, `credential`) to `[REDACTED]` in `sanitizeDetails()` (`src/audit/audit-chain.js`).
- **Consequences:** Database tampering is immediately flagged by `GET /api/audit/verify` (`400 Bad Request`), and non-admin audit queries are strictly scoped to `req.user.id`.

## ADR-007: Retain `minio@8.0.7` Rather Than Downgrading to `7.1.3`
- **Context:** `npm audit` reports 4 transitive advisories (`decode-uri-component`, `query-string`, `stream-json`) under `minio@8.0.7` and recommends `npm audit fix --force` (which downgrades to `minio@7.1.3`, a breaking major change). Non-breaking `npm audit fix` resolved `body-parser`, `qs`, and `fast-xml-parser` (`7 -> 4` total advisories, `0` critical).
- **Decision:** Apply safe `npm audit fix`, keep `minio@8.0.7` with strict filename sanitization, executable blocking, size limits, and `MemoryStorageClient` fallback, and document the upstream transitive advisories for future `minio` 8.x patch adoption.
- **Consequences:** All 70 tests pass without breaking MinIO v8 streaming compatibility.
