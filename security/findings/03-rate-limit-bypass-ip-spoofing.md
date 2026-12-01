# Finding 03: Rate-Limit & Brute-Force Bypass via X-Forwarded-For Spoofing

- **Finding ID:** `SV-RT-03`
- **Severity:** High (CVSS 7.5)
- **Category:** OWASP A07:2021 Identification and Authentication Failures / CWE-307, CWE-348
- **Target Branch Assessed:** `vulnerable` (local loopback instance at `127.0.0.1`)
- **Affected Component:** Gateway IP extraction middleware (`src/gateway/gateway.js`, `src/gateway/ip.js`)

## Summary
The API gateway trusts client-supplied `X-Forwarded-For` headers unconditionally (`trustProxy: true` by default). Attackers can forge an arbitrary IPv4 address per request to evade per-IP rate limiting on `/api/auth/*` and `/api/vault/*` endpoints.

## Root Cause
In `src/gateway/gateway.js` on the `vulnerable` branch, `createGatewayMiddleware` overrides `trustProxy` to `true` when `options.trustProxy` is omitted. As a result, `getClientIp(req, options)` accepts the leftmost IP in the attacker-controlled `X-Forwarded-For` header without validating that the immediate socket peer is a trusted reverse proxy.

## Local Proof-of-Concept & Observed Evidence
Executed via `node scripts/red-team-attack.js` against a local SecureVault server bound to `127.0.0.1` with `AUTH_RATE_LIMIT=5`:

1. Attacker sends 10 consecutive failed login attempts (`POST /api/auth/login`) across target accounts (`spray1@local.test` … `spray10@local.test`), rotating `X-Forwarded-For: 198.51.100.<N>` on each request.
2. **Observed Output:**
   ```json
   {
     "authLimitConfigured": 5,
     "attemptsSent": 10,
     "hit429": false,
     "sampleHeaders": [
       {"attempt": 1, "spoofedIp": "198.51.100.1", "status": 401, "remaining": "4"},
       {"attempt": 2, "spoofedIp": "198.51.100.2", "status": 401, "remaining": "4"},
       {"attempt": 3, "spoofedIp": "198.51.100.3", "status": 401, "remaining": "4"}
     ],
     "exploited": true
   }
   ```
   Every request received a fresh bucket (`X-RateLimit-Remaining: 4` out of `5`) and none triggered `429 Too Many Requests`.

## Impact
Enables high-speed password spraying, credential stuffing, and API exhaustion attacks against authentication endpoints without triggering IP-based rate-limit defenses.

## Recommended Remediation
- Default `trustProxy` to `false` in `createGatewayMiddleware` and `getClientIp` so `X-Forwarded-For` is ignored unless explicitly enabled with a trusted proxy allowlist.
- When deployed behind a reverse proxy or load balancer, configure `trustProxy` to an explicit list of trusted proxy IPs and walk `X-Forwarded-For` right-to-left.

---

## Phase 9 Hardening Verification (Before / After Evidence)

- **Fix Commit:** `security: fix rate-limit bypass via X-Forwarded-For spoofing (finding 03)` (`51e87a1`)
- **Regression Test:** `tests/security-hardening.test.js` (`Finding 03 (SV-RT-03)`)

### Before Hardening (`vulnerable` branch)
```json
{
  "authLimitConfigured": 5,
  "attemptsSent": 10,
  "hit429": false,
  "sampleHeaders": [
    {"attempt": 1, "spoofedIp": "198.51.100.1", "status": 401, "remaining": "4"},
    {"attempt": 2, "spoofedIp": "198.51.100.2", "status": 401, "remaining": "4"},
    {"attempt": 3, "spoofedIp": "198.51.100.3", "status": 401, "remaining": "4"}
  ],
  "exploited": true
}
```

### After Hardening (`phase-9-hardening` branch)
```json
{
  "authLimitConfigured": 5,
  "hit429": true,
  "attempts": [
    {"attempt": 1, "spoofedIp": "198.51.100.1", "status": 401, "remaining": "4"},
    {"attempt": 2, "spoofedIp": "198.51.100.2", "status": 401, "remaining": "3"},
    {"attempt": 3, "spoofedIp": "198.51.100.3", "status": 401, "remaining": "2"},
    {"attempt": 4, "spoofedIp": "198.51.100.4", "status": 401, "remaining": "1"},
    {"attempt": 5, "spoofedIp": "198.51.100.5", "status": 401, "remaining": "0"},
    {"attempt": 6, "spoofedIp": "198.51.100.6", "status": 429, "remaining": "0"},
    {"attempt": 7, "spoofedIp": "198.51.100.7", "status": 429, "remaining": "0"}
  ]
}
```
