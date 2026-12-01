# Finding 04: Broken Session Revocation (Revoked Access JWT Replay)

- **Finding ID:** `SV-RT-04`
- **Severity:** High (CVSS 7.4)
- **Category:** OWASP A07:2021 Identification and Authentication Failures / CWE-613
- **Target Branch Assessed:** `vulnerable` (local loopback instance at `127.0.0.1`)
- **Affected Component:** JWT authentication middleware (`src/middleware/auth.js`)

## Summary
When a user explicitly revokes an active session via `DELETE /api/sessions/:id` (or terminates all other devices via `POST /api/sessions/revoke-others`), the session row in SQLite is marked `is_revoked = 1`, yet `requireAuth` no longer checks `sessions.is_revoked`. Any previously issued access JWT remains valid until its 15-minute expiration.

## Root Cause
In `src/middleware/auth.js` on the `vulnerable` branch, the session revocation check querying `SELECT is_revoked FROM sessions WHERE id = ?` for `payload.sid` was removed from `requireAuth`. Token validation relies solely on stateless JWT signature and `exp` verification.

## Local Proof-of-Concept & Observed Evidence
Executed via `node scripts/red-team-attack.js` against a local SecureVault server bound to `127.0.0.1`:

1. User (`victim@local.test`) logs in and receives an access JWT bound to session `bd1e0235-7540-4900-a754-6c2379a48d57`.
2. The user revokes that session via `DELETE /api/sessions/bd1e0235-7540-4900-a754-6c2379a48d57` (`200 OK`).
3. An attacker holding the previously captured access JWT immediately calls `GET /api/vault/items`.
4. **Observed Output:**
   ```json
   {"revokedSessionId":"bd1e0235-7540-4900-a754-6c2379a48d57","revokeStatus":200,"replayStatus":200,"itemsAccessibleAfterRevoke":1,"exploited":true}
   ```
   The revoked access JWT continued to return `200 OK` and exposed the user's vault inventory.

## Impact
Users cannot immediately evict a compromised device or stolen access token. An attacker can continue reading/modifying vault secrets, uploading/downloading encrypted files, or calling admin endpoints for up to 15 minutes after revocation.

## Recommended Remediation
- Restore the real-time `sessions.is_revoked` check inside `requireAuth` (rejecting revoked sessions with `401 SESSION_REVOKED`).
- Ensure `tests/sessions-audit.test.js` covers immediate access-JWT invalidation upon `DELETE /api/sessions/:id` and `POST /api/sessions/revoke-others`.

---

## Phase 9 Hardening Verification (Before / After Evidence)

- **Fix Commit:** `security: fix revoked session JWT replay (finding 04)` (`73906c5`)
- **Regression Test:** `tests/security-hardening.test.js` (`Finding 04 (SV-RT-04)`)

### Before Hardening (`vulnerable` branch)
```json
{"revokedSessionId":"bd1e0235-7540-4900-a754-6c2370d369c6","revokeStatus":200,"replayStatus":200,"itemsAccessibleAfterRevoke":1,"exploited":true}
```

### After Hardening (`phase-9-hardening` branch)
```json
{"revokeStatus":200,"replayStatus":401,"code":"SESSION_REVOKED","error":"Session has been revoked. Please sign in again."}
```
- Verified `requireAuth` validates session existence, `is_revoked !== 1`, and `expires_at` against the `sessions` table on every request.
