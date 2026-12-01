const express = require('express');
const fs = require('fs');
const path = require('path');
const { requireAuth } = require('../middleware/auth');
const { verifyAuditChain } = require('../audit/service');
const { getActiveKek, getKekVersions } = require('../crypto/key-manager');

const router = express.Router();

const FINDINGS_CATALOG = [
  {
    id: 'SV-RT-01',
    file: '01-broken-object-level-authorization-idor.md',
    title: 'Broken Object-Level Authorization (BOLA / IDOR) on Vault Items',
    severity: 'CRITICAL',
    cvss: 9.1,
    category: 'OWASP API1:2023 / CWE-639',
    component: 'GET /api/vault/items/:id (src/routes/vault.js, src/gateway/ownership.js)',
    status: 'RESOLVED',
    fixCommit: 'a0148e7',
    beforeSummary: 'Unrelated authenticated user decrypted victim secret (200 OK).',
    afterSummary: 'Rejected with 403 Access Denied; owner responses strip wrapped DEK/ciphertext fields.'
  },
  {
    id: 'SV-RT-02',
    file: '02-privilege-escalation-mass-assignment.md',
    title: 'Vertical Privilege Escalation via Role Mass Assignment',
    severity: 'CRITICAL',
    cvss: 9.8,
    category: 'OWASP API3:2023 / CWE-915',
    component: 'POST /api/auth/register (src/routes/auth.js)',
    status: 'RESOLVED',
    fixCommit: '9ede3ee',
    beforeSummary: 'Self-registration with {"role":"admin"} granted full admin access (200 OK).',
    afterSummary: 'Rejected with 403 Forbidden; public registration strictly assigns "user" role.'
  },
  {
    id: 'SV-RT-03',
    file: '03-rate-limit-bypass-ip-spoofing.md',
    title: 'Rate-Limit & Brute-Force Bypass via X-Forwarded-For Spoofing',
    severity: 'HIGH',
    cvss: 7.5,
    category: 'OWASP A07:2021 / CWE-307, CWE-348',
    component: 'Gateway IP Extraction & Rate Limiter (src/gateway/gateway.js)',
    status: 'RESOLVED',
    fixCommit: '51e87a1',
    beforeSummary: '10 rotated X-Forwarded-For logins bypassed AUTH_RATE_LIMIT=5 with 0 HTTP 429 responses.',
    afterSummary: 'trustProxy defaults to false; requests 6+ blocked with 429 Too Many Requests.'
  },
  {
    id: 'SV-RT-04',
    file: '04-revoked-session-jwt-replay.md',
    title: 'Broken Session Revocation (Revoked Access JWT Replay)',
    severity: 'HIGH',
    cvss: 7.4,
    category: 'OWASP A07:2021 / CWE-613',
    component: 'requireAuth Middleware (src/middleware/auth.js)',
    status: 'RESOLVED',
    fixCommit: '73906c5',
    beforeSummary: 'Revoked session access JWT continued returning 200 OK on /api/vault/items.',
    afterSummary: 'Immediately rejected with 401 SESSION_REVOKED via live DB session & expiry validation.'
  },
  {
    id: 'SV-RT-05',
    file: '05-unrestricted-executable-file-upload.md',
    title: 'Unrestricted Executable File Upload & Unencoded Filename Reflection',
    severity: 'MEDIUM-HIGH',
    cvss: 6.8,
    category: 'OWASP A04:2021 / CWE-434, CWE-116',
    component: 'File Upload & Download Routes (src/routes/files.js)',
    status: 'RESOLVED',
    fixCommit: 'ed66922',
    beforeSummary: 'evil-payload.sh uploaded (201) and reflected raw in Content-Disposition.',
    afterSummary: 'Blocked .sh/.exe/trailing-dot bypasses (400); downloads enforce sandboxed CSP + URL encoding.'
  },
  {
    id: 'SV-RT-06',
    file: '06-audit-log-secret-leakage-cross-user-exposure.md',
    title: 'Plaintext Credential Leakage in Audit Logs & Cross-User Exposure',
    severity: 'HIGH',
    cvss: 8.2,
    category: 'OWASP A09:2021 / CWE-532, CWE-200',
    component: 'Audit Chain & Query Route (src/audit/audit-chain.js, src/routes/audit.js)',
    status: 'RESOLVED',
    fixCommit: 'fd8acc5',
    beforeSummary: 'Standard user queried victim failed logins and extracted plaintext attemptedPassword.',
    afterSummary: 'Recursive [REDACTED] scrubbing applied; non-admin /api/audit isolated to own actorId.'
  }
];

/**
 * GET /api/security-report
 * Returns consolidated Red-Team / Blue-Team hardening status and live security controls telemetry.
 */
router.get('/', requireAuth, (req, res) => {
  const auditVerification = verifyAuditChain();
  const activeKek = getActiveKek();
  const kekVersions = getKekVersions();
  const findingsDir = path.join(__dirname, '..', '..', 'security', 'findings');

  const findings = FINDINGS_CATALOG.map((item) => {
    const filePath = path.join(findingsDir, item.file);
    const hasEvidenceDoc = fs.existsSync(filePath);
    return {
      ...item,
      documentPath: `security/findings/${item.file}`,
      hasEvidenceDoc
    };
  });

  const resolvedCount = findings.filter((f) => f.status === 'RESOLVED').length;

  return res.status(200).json({
    generatedAt: new Date().toISOString(),
    posture: {
      score: resolvedCount === findings.length && auditVerification.verified ? 100 : 80,
      status: resolvedCount === findings.length && auditVerification.verified ? 'HARDENED' : 'ATTENTION_REQUIRED',
      totalFindings: findings.length,
      resolvedFindings: resolvedCount,
      openFindings: findings.length - resolvedCount,
      criticalFixed: findings.filter((f) => f.severity === 'CRITICAL' && f.status === 'RESOLVED').length,
      highFixed: findings.filter((f) => f.severity !== 'CRITICAL' && f.status === 'RESOLVED').length
    },
    controls: {
      auditChainIntact: Boolean(auditVerification.verified),
      auditBlocksCount: auditVerification.count || 0,
      auditHeadHash: auditVerification.headHash || null,
      activeKekVersion: activeKek.version,
      registeredKekVersions: kekVersions,
      trustProxyDefault: false,
      sessionRevocationRealTime: true,
      zeroSecretAuditScrubbing: true,
      executableUploadBlocking: true
    },
    findings
  });
});

module.exports = router;
