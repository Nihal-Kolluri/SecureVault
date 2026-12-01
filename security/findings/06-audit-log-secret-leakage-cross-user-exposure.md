# Finding 06: Plaintext Credential Leakage in Audit Logs & Cross-User Audit Exposure

- **Finding ID:** `SV-RT-06`
- **Severity:** High (CVSS 8.2)
- **Category:** OWASP A09:2021 Security Logging and Monitoring Failures / CWE-532, CWE-200
- **Target Branch Assessed:** `vulnerable` (local loopback instance at `127.0.0.1`)
- **Affected Components:** `src/audit/audit-chain.js`, `src/routes/auth.js`, `src/routes/audit.js`

## Summary
Three combined weaknesses expose plaintext user passwords across tenant boundaries via the audit trail:
1. `POST /api/auth/login` attaches `attemptedPassword` to `AUTH_LOGIN_FAILED` audit event details.
2. `sanitizeDetails()` in `src/audit/audit-chain.js` no longer redacts sensitive keys (`password`, `secret`, `token`, `key`, etc.).
3. `GET /api/audit` no longer restricts non-admin callers to their own `actorId`, returning all users' audit entries to any authenticated user.

## Root Cause
- In `src/audit/audit-chain.js` (`vulnerable` branch), `sanitizeDetails` returns `JSON.stringify(details)` directly without running the Zero-Secret key redaction loop.
- In `src/routes/auth.js`, failed logins include `attemptedPassword` in `recordAudit({ details: ... })`.
- In `src/routes/audit.js`, `GET /api/audit` uses `const actorId = req.query.actorId || null;` instead of forcing `req.user.id` for non-admin users.

## Local Proof-of-Concept & Observed Evidence
Executed via `node scripts/red-team-attack.js` against a local SecureVault server bound to `127.0.0.1`:

1. Victim (`victim@local.test`) has a failed login attempt with password `VictimTypedSecret1!`.
2. Unprivileged standard user (`attacker@local.test`) queries `GET /api/audit?action=AUTH_LOGIN_FAILED`.
3. **Observed Output:**
   ```json
   {
     "auditQueryStatus": 200,
     "totalLogsVisibleToStandardUser": 11,
     "victimEmailExposed": true,
     "leakedPasswordValue": "VictimTypedSecret1!",
     "exploited": true
   }
   ```

## Impact
Any low-privileged authenticated user can read system-wide audit logs and harvest other users' attempted passwords (including minor typos of real master passwords) and sensitive metadata in plaintext.

## Recommended Remediation
- Remove `attemptedPassword` (and all secret/credential fields) from `recordAudit` call sites.
- Restore Zero-Secret redaction (`[REDACTED]`) in `sanitizeDetails()` in `src/audit/audit-chain.js` for all sensitive key patterns.
- Enforce `actorId = isAdmin ? (req.query.actorId || null) : req.user.id` in `GET /api/audit` so standard users cannot inspect other users' audit events.

---

## Phase 9 Hardening Verification (Before / After Evidence)

- **Fix Commit:** `security: fix audit log secret leakage and cross-user exposure (finding 06)` (`fd8acc5`)
- **Regression Test:** `tests/security-hardening.test.js` (`Finding 06 (SV-RT-06)`)

### Before Hardening (`vulnerable` branch)
```json
{
  "auditQueryStatus": 200,
  "totalLogsVisibleToStandardUser": 11,
  "victimEmailExposed": true,
  "leakedPasswordValue": "VictimTypedSecret1!",
  "exploited": true
}
```

### After Hardening (`phase-9-hardening` branch)
```json
{"auditQueryStatus":200,"totalLogsVisibleToAttacker":0,"victimLogsExposed":0}
```
- Verified `sanitizeDetails()` recursively redacts nested object/array sensitive keys to `[REDACTED]` and `GET /api/audit` restricts non-admin callers to their own `actorId`.
