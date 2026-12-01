# Finding 02: Vertical Privilege Escalation via Role Mass Assignment

- **Finding ID:** `SV-RT-02`
- **Severity:** Critical (CVSS 9.8)
- **Category:** OWASP API3:2023 Broken Object Property Level Authorization / CWE-915
- **Target Branch Assessed:** `vulnerable` (local loopback instance at `127.0.0.1`)
- **Affected Endpoint:** `POST /api/auth/register` (`src/routes/auth.js`)

## Summary
The public registration endpoint `POST /api/auth/register` accepts a client-supplied `role` property from `req.body` and passes it directly to `registerUser({ email, password, role })`. Because `registerUser` honors `'admin'`, `'manager'`, and `'user'`, any unauthenticated attacker can register an account with full `admin` privileges.

## Root Cause
In `src/routes/auth.js` on the `vulnerable` branch, the route extracts `{ email, password, role } = req.body || {}` instead of hardcoding `role: 'user'` for public self-registration.

## Local Proof-of-Concept & Observed Evidence
Executed via `node scripts/red-team-attack.js` against a local SecureVault server bound to `127.0.0.1`:

1. An unauthenticated caller submits:
   ```http
   POST /api/auth/register HTTP/1.1
   Host: 127.0.0.1:59798
   Content-Type: application/json

   {"email":"rogue@local.test","password":"RoguePass1!","role":"admin"}
   ```
2. The caller signs in as `rogue@local.test` and queries admin-only endpoints `GET /api/admin/users` and `GET /api/admin/stats`.
3. **Observed Output:**
   ```json
   {"registeredRole":"admin","adminUsersStatus":200,"exposedUsersCount":3,"adminStatsStatus":200,"exploited":true}
   ```
   The newly registered account was granted `admin` and received `200 OK` from privileged administrative endpoints.

## Impact
Full administrative takeover of the platform: unauthenticated attackers can self-provision `admin` accounts, enumerate all registered users, alter user roles (`PUT /api/admin/users/:id/role`), and view system-wide telemetry and audit logs.

## Recommended Remediation
- Strip/ignore `role` from `req.body` in `POST /api/auth/register` and enforce `role: 'user'` at registration.
- Restrict role upgrades strictly to authenticated `admin` callers via `PUT /api/admin/users/:id/role` guarded by `requireRole(ROLES.ADMIN)`.

---

## Phase 9 Hardening Verification (Before / After Evidence)

- **Fix Commit:** `security: fix privilege escalation via role mass assignment (finding 02)` (`9ede3ee`)
- **Regression Test:** `tests/security-hardening.test.js` (`Finding 02 (SV-RT-02)`)

### Before Hardening (`vulnerable` branch)
```json
{"registeredRole":"admin","adminUsersStatus":200,"exposedUsersCount":3,"adminStatsStatus":200,"exploited":true}
```

### After Hardening (`phase-9-hardening` branch)
```json
{"status":403,"error":"Role assignment is prohibited during self-registration."}
```
- Confirmed legitimate registrations omit/default `role` to `"user"` and receive `403 Forbidden` when calling `/api/admin/users`.
