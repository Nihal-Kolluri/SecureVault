# Finding 05: Unrestricted Executable File Upload & Unencoded Filename Reflection

- **Finding ID:** `SV-RT-05`
- **Severity:** Medium-High (CVSS 6.8)
- **Category:** OWASP A04:2021 Insecure Design / CWE-434, CWE-116
- **Target Branch Assessed:** `vulnerable` (local loopback instance at `127.0.0.1`)
- **Affected Endpoints:** `POST /api/files/upload`, `GET /api/files/:id/download` (`src/routes/files.js`)

## Summary
The file upload pipeline accepts executable file extensions (such as `.sh`, `.exe`, `.bat`, `.ps1`) without invoking `sanitizeFilename()` or `isDisallowedExtension()`, and the download endpoint reflects the raw stored filename unencoded in the `Content-Disposition` response header.

## Root Cause
In `src/routes/files.js` on the `vulnerable` branch:
1. `POST /api/files/upload` assigns `const filename = rawFilename` directly instead of calling `sanitizeFilename(rawFilename)` and rejecting blocked executable extensions via `isDisallowedExtension(filename)`.
2. `GET /api/files/:id/download` emits `Content-Disposition: attachment; filename="${file.filename}"` without `encodeURIComponent(...)`.

## Local Proof-of-Concept & Observed Evidence
Executed via `node scripts/red-team-attack.js` against a local SecureVault server bound to `127.0.0.1`:

1. Authenticated user uploads a multipart file named `evil-payload.sh` containing `#!/bin/sh\necho pwned\n` to `POST /api/files/upload`.
2. User downloads the stored file via `GET /api/files/:id/download`.
3. **Observed Output:**
   ```json
   {
     "uploadStatus": 201,
     "storedFilename": "evil-payload.sh",
     "downloadStatus": 200,
     "contentDisposition": "attachment; filename=\"evil-payload.sh\"",
     "exploited": true
   }
   ```

## Impact
Allows storage and distribution of dangerous executable payloads (`.sh`, `.exe`, `.bat`, `.jar`) through the vault's file store, and creates risk of HTTP header / filename manipulation when unencoded filenames are reflected into `Content-Disposition`.

## Recommended Remediation
- Enforce `sanitizeFilename(rawFilename)` (stripping path components, null bytes, and control characters) and `isDisallowedExtension(filename)` (returning `400 Bad Request` for blocked executable extensions) on `POST /api/files/upload`.
- URL-encode `file.filename` via `encodeURIComponent(file.filename)` in `Content-Disposition` on `GET /api/files/:id/download`.

---

## Phase 9 Hardening Verification (Before / After Evidence)

- **Fix Commit:** `security: fix unrestricted executable file upload and filename reflection (finding 05)` (`ed66922`)
- **Regression Test:** `tests/security-hardening.test.js` (`Finding 05 (SV-RT-05)`)

### Before Hardening (`vulnerable` branch)
```json
{
  "uploadStatus": 201,
  "storedFilename": "evil-payload.sh",
  "downloadStatus": 200,
  "contentDisposition": "attachment; filename=\"evil-payload.sh\"",
  "exploited": true
}
```

### After Hardening (`phase-9-hardening` branch)
```json
{"uploadStatus":400,"error":"Executable files with extension '.sh' are disallowed for security."}
```
- Verified trailing-dot bypasses (`evil-payload.sh.`) are rejected (`400`), traversal characters/quotes are stripped, and downloads include `Content-Security-Policy: default-src 'none'; sandbox`, `X-Content-Type-Options: nosniff`, and URL-encoded `Content-Disposition`.
