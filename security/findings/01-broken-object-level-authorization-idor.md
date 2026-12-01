# Finding 01: Broken Object-Level Authorization (BOLA / IDOR) on Vault Items

- **Finding ID:** `SV-RT-01`
- **Severity:** Critical (CVSS 9.1)
- **Category:** OWASP API1:2023 Broken Object Level Authorization / CWE-639
- **Target Branch Assessed:** `vulnerable` (local loopback instance at `127.0.0.1`)
- **Affected Endpoint:** `GET /api/vault/items/:id` (`src/routes/vault.js`)

## Summary
The `GET /api/vault/items/:id` endpoint validates that the caller possesses a valid JWT (`requireAuth`), but fails to enforce resource ownership or explicit sharing permissions (`requireOwnershipOrShare('read')`). Any authenticated user who supplies another user's vault item UUID can retrieve and decrypt the victim's confidential secret plaintext.

## Root Cause
In `src/routes/vault.js` on the `vulnerable` branch, `requireOwnershipOrShare('read')` was omitted from `router.get('/items/:id', ...)`. The handler queries `SELECT * FROM vault_items WHERE id = ?` directly by `req.params.id` and calls `decryptEnvelope(...)` without checking whether `item.user_id === req.user.id` or whether an entry exists in `item_shares`.

## Local Proof-of-Concept & Observed Evidence
Executed via `node scripts/red-team-attack.js` against a local SecureVault server bound to `127.0.0.1`:

1. User A (`victim@local.test`) creates a vault item titled `"Prod Stripe Key"` storing plaintext secret `VaultSecret99!`.
2. User B (`attacker@local.test`), an unrelated standard account with zero shared access, sends:
   ```http
   GET /api/vault/items/<victimItemId> HTTP/1.1
   Host: 127.0.0.1:59798
   Authorization: Bearer <attackerToken>
   ```
3. **Observed Response:**
   ```json
   {"status":200,"leakedTitle":"Prod Stripe Key","leakedSecret":"VaultSecret99!","exploited":true}
   ```
   The server decrypted the envelope under the victim's DEK/KEK and returned `200 OK` with the victim's plaintext secret.

## Impact
Complete cross-tenant confidentiality breach: any authenticated user can read and decrypt any other user's vault secrets, API keys, and historical versions if they obtain or guess an item UUID.

## Recommended Remediation
- Reinstate `requireOwnershipOrShare('read')` middleware on `GET /api/vault/items/:id` (and enforce ownership/share checks across all item, version, and file endpoints).
- Verify automated authorization tests (`tests/rbac.test.js` and `tests/vault-encryption.test.js`) fail on `403 Forbidden` for unauthorized users.

---

## Phase 9 Hardening Verification (Before / After Evidence)

- **Fix Commit:** `security: fix broken object-level authorization IDOR (finding 01)` (`a0148e7`)
- **Regression Test:** `tests/security-hardening.test.js` (`Finding 01 (SV-RT-01)`)

### Before Hardening (`vulnerable` branch)
```json
{"status":200,"leakedTitle":"Prod Stripe Key","leakedSecret":"VaultSecret99!","exploited":true}
```

### After Hardening (`phase-9-hardening` branch)
```json
{"status":403,"error":"Access denied: You do not have permission to access this resource."}
```
- Verified owner reads also strip internal `encrypted_dek`, `dek_iv`, `dek_tag`, `ciphertext`, `iv`, and `tag` envelope blobs from `item` metadata.
