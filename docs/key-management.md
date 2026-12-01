# SecureVault Key Management Documentation

## Cryptographic Key Hierarchy

SecureVault uses **two-tier envelope encryption** so master keys never directly encrypt bulk vault secrets or files, and Data Encryption Keys (DEKs) are never stored in plaintext.

```text
  [ Master Key / KEK (256-bit, Versioned: kek_v1, kek_v2, ...) ]
         │
         │ wraps / unwraps via AES-256-GCM (random 96-bit dek_iv + 128-bit dek_tag)
         ▼
  [ Per-Record DEK (256-bit CSPRNG random per secret version / file) ]
         │
         │ encrypts payload via AES-256-GCM (random 96-bit iv + 128-bit tag + AAD)
         ▼
  [ Ciphertext stored in SQLite (vault_items / vault_item_versions) or MinIO (vault_files) ]
```

## Key Types & Specifications

| Key Type | Size / Algorithm | Storage & Lifetime | Source Module |
| :--- | :--- | :--- | :--- |
| **KEK (Key Encryption Key)** | 256-bit (32 bytes) AES-256-GCM | Loaded from `MASTER_KEY` / `KEK_V1` into in-memory `kekRegistry`; rotated on demand into versioned slots (`kek_v2`, …). | [`src/crypto/key-manager.js`](../src/crypto/key-manager.js) |
| **DEK (Data Encryption Key)** | 256-bit (`crypto.randomBytes(32)`) | Unique per secret creation, per secret version update, and per file upload. Stored only AES-256-GCM wrapped (`encrypted_dek`, `dek_iv`, `dek_tag`). | [`src/crypto/envelope.js`](../src/crypto/envelope.js), [`src/crypto/stream-crypto.js`](../src/crypto/stream-crypto.js) |
| **Password Hash (Argon2id)** | Argon2id (`m=19456` / 19 MiB, `t=2`, `p=1`) | Stored as PHC string in `users.password_hash`. Includes `dummyVerify()` against `DUMMY_HASH` to prevent user enumeration timing leaks. | [`src/auth/hash.js`](../src/auth/hash.js) |
| **Access JWT Signing Key** | HMAC-SHA256 (`JWT_SECRET`) | 15-minute access token TTL (`900s`). Validated on every request alongside live `sessions.is_revoked` check. | [`src/auth/tokens.js`](../src/auth/tokens.js), [`src/middleware/auth.js`](../src/middleware/auth.js) |
| **Refresh Token** | 256-bit (`crypto.randomBytes(32)` hex) | 7-day TTL. Only SHA-256 digest (`hashToken()`) stored in `sessions.refresh_token_hash` and `consumed_tokens`. | [`src/auth/tokens.js`](../src/auth/tokens.js) |
| **TOTP / MFA Recovery Codes** | `otplib` TOTP + 8x `XXXX-XXXX` codes | Recovery codes hashed with Argon2id in `recovery_codes.code_hash` and marked `used_at` on first use. | [`src/auth/mfa.js`](../src/auth/mfa.js) |

## Additional Authenticated Data (AAD) Binding

To defeat ciphertext-swapping / transposition attacks across records or versions, every AES-256-GCM encryption binds immutable context as AAD:

- **Vault Secrets:** `aad = "${itemId}:v${version}"`
- **Encrypted Files:** `aad = "file:${fileId}:${userId}:${filename}"`

Modifying 1 bit of ciphertext, `iv`, `tag`, `encrypted_dek`, `dek_iv`, `dek_tag`, or attempting to decrypt under another `itemId`/`version`/`filename` triggers `ERR_CIPHERTEXT_TAMPER` or `ERR_DEK_TAMPER` (`400 Bad Request`).

## Zero-Downtime Key Rotation

1. `POST /api/vault/rotate-keys` invokes `rotateActiveKek(newVersion)` to generate and register a new 256-bit KEK in `kekRegistry` and advance `activeKekVersion`.
2. Every row in `vault_items` and `vault_item_versions` where `kek_version != activeKekVersion` has its DEK unwrapped under the old KEK and re-wrapped under the new active KEK via `rewrapEnvelope()`.
3. **Payload ciphertext is never decrypted or re-encrypted during KEK rotation**, minimizing plaintext exposure in memory and avoiding bulk I/O.
4. `KEK_ROTATE` event is recorded in the hash-chained audit ledger (`itemsRotated`, `versionsRotated`, `activeKekVersion`).

## Production Hardening Recommendations

- Supply a strong 64-hex-character `MASTER_KEY` and `JWT_SECRET` via environment/secret manager (never commit `.env`; pre-commit scanning enforced via `scripts/secret-scan.js`).
- Back `kekRegistry` with an external KMS/HSM (AWS KMS, HashiCorp Vault Transit, GCP KMS) in production so wrapped KEK history persists across process restarts.
- Enforce TLS termination at the reverse proxy with explicit `trustProxy` allowlisting matching the proxy's private IP.
