const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { initDatabase, closeDatabase } = require('../src/db/database');
const { resetRateLimits } = require('../src/gateway/rate-limiter');
const { MemoryStorageClient } = require('../src/storage/memory-storage');
const { setStorageClient, resetStorageClient } = require('../src/storage/minio');
const { createApp } = require('../src/app');

test.beforeEach(async () => {
  closeDatabase();
  initDatabase(':memory:');
  await resetRateLimits();
  resetStorageClient();
  setStorageClient(new MemoryStorageClient());
});

test.afterEach(() => {
  closeDatabase();
});

/* -------------------------------------------------------------------------- */
/*       Finding 01 (SV-RT-01): Broken Object-Level Authorization (IDOR)      */
/* -------------------------------------------------------------------------- */

test('Finding 01 (SV-RT-01): blocks cross-user IDOR on GET /api/vault/items/:id and strips wrapped DEK fields', async () => {
  const app = createApp({ enableRateLimit: false });

  await request(app)
    .post('/api/auth/register')
    .send({ email: 'victim01@local.test', password: 'VictimPass1!' })
    .expect(201);
  const victimLogin = await request(app)
    .post('/api/auth/login')
    .send({ email: 'victim01@local.test', password: 'VictimPass1!' })
    .expect(200);

  const createRes = await request(app)
    .post('/api/vault/items')
    .set('Authorization', `Bearer ${victimLogin.body.accessToken}`)
    .send({ title: 'Prod Stripe Key', category: 'api_key', secret: 'VaultSecret99!' })
    .expect(201);
  const victimItemId = createRes.body.item.id;

  // Owner read succeeds and does NOT expose raw encrypted_dek/ciphertext envelope internals
  const ownerRead = await request(app)
    .get(`/api/vault/items/${victimItemId}`)
    .set('Authorization', `Bearer ${victimLogin.body.accessToken}`)
    .expect(200);
  assert.equal(ownerRead.body.secret, 'VaultSecret99!');
  assert.equal(ownerRead.body.item.encrypted_dek, undefined);
  assert.equal(ownerRead.body.item.ciphertext, undefined);

  // Unrelated attacker cannot read victim's item
  await request(app)
    .post('/api/auth/register')
    .send({ email: 'attacker01@local.test', password: 'Attacker1!' })
    .expect(201);
  const attackerLogin = await request(app)
    .post('/api/auth/login')
    .send({ email: 'attacker01@local.test', password: 'Attacker1!' })
    .expect(200);

  const idorAttempt = await request(app)
    .get(`/api/vault/items/${victimItemId}`)
    .set('Authorization', `Bearer ${attackerLogin.body.accessToken}`);

  assert.equal(idorAttempt.status, 403);
  assert.equal(idorAttempt.body.secret, undefined);
  assert.match(idorAttempt.body.error, /Access denied/i);
});

/* -------------------------------------------------------------------------- */
/*     Finding 02 (SV-RT-02): Privilege Escalation via Role Mass Assignment   */
/* -------------------------------------------------------------------------- */

test('Finding 02 (SV-RT-02): blocks self-registration with privileged role mass assignment', async () => {
  const app = createApp({ enableRateLimit: false });

  const regAttempt = await request(app)
    .post('/api/auth/register')
    .send({ email: 'rogue02@local.test', password: 'RoguePass1!', role: 'admin' });

  assert.equal(regAttempt.status, 403);
  assert.match(regAttempt.body.error, /prohibited/i);

  // Legitimate registration defaults to user and cannot access admin routes
  const legitReg = await request(app)
    .post('/api/auth/register')
    .send({ email: 'user02@local.test', password: 'UserPass1!' })
    .expect(201);
  assert.equal(legitReg.body.user.role, 'user');

  const loginRes = await request(app)
    .post('/api/auth/login')
    .send({ email: 'user02@local.test', password: 'UserPass1!' })
    .expect(200);

  const adminAttempt = await request(app)
    .get('/api/admin/users')
    .set('Authorization', `Bearer ${loginRes.body.accessToken}`);
  assert.equal(adminAttempt.status, 403);
});

/* -------------------------------------------------------------------------- */
/*     Finding 03 (SV-RT-03): Rate-Limit Bypass via X-Forwarded-For Spoofing  */
/* -------------------------------------------------------------------------- */

test('Finding 03 (SV-RT-03): ignores rotating X-Forwarded-For headers by default and enforces 429 rate limit', async () => {
  const { createRateLimiter } = require('../src/gateway/rate-limiter');
  const { createGatewayMiddleware } = require('../src/gateway/gateway');
  const express = require('express');

  const miniApp = express();
  miniApp.use(createGatewayMiddleware()); // defaults trustProxy = false
  miniApp.use('/api/auth', createRateLimiter({
    prefix: 'rl:finding03',
    limit: 5,
    windowMs: 60000
  }));
  miniApp.post('/api/auth/login', (req, res) => res.status(401).json({ error: 'Invalid credentials' }));

  const statuses = [];
  for (let i = 1; i <= 7; i++) {
    const res = await request(miniApp)
      .post('/api/auth/login')
      .set('X-Forwarded-For', `198.51.100.${i}`)
      .send({ email: `spray${i}@local.test`, password: 'WrongPass1!' });
    statuses.push(res.status);
  }

  assert.deepEqual(statuses.slice(0, 5), [401, 401, 401, 401, 401]);
  assert.equal(statuses[5], 429);
  assert.equal(statuses[6], 429);
});

/* -------------------------------------------------------------------------- */
/*          Finding 04 (SV-RT-04): Revoked Session Access JWT Replay          */
/* -------------------------------------------------------------------------- */

test('Finding 04 (SV-RT-04): rejects revoked session access JWT immediately on vault endpoints', async () => {
  const app = createApp({ enableRateLimit: false });

  await request(app)
    .post('/api/auth/register')
    .send({ email: 'sess04@local.test', password: 'VictimPass1!' })
    .expect(201);

  const loginRes = await request(app)
    .post('/api/auth/login')
    .send({ email: 'sess04@local.test', password: 'VictimPass1!' })
    .expect(200);
  const accessToken = loginRes.body.accessToken;

  const sessList = await request(app)
    .get('/api/sessions')
    .set('Authorization', `Bearer ${accessToken}`)
    .expect(200);
  const currentSid = sessList.body.sessions.find((s) => s.isCurrent).id;

  await request(app)
    .delete(`/api/sessions/${currentSid}`)
    .set('Authorization', `Bearer ${accessToken}`)
    .expect(200);

  const replayRes = await request(app)
    .get('/api/vault/items')
    .set('Authorization', `Bearer ${accessToken}`);

  assert.equal(replayRes.status, 401);
  assert.equal(replayRes.body.code, 'SESSION_REVOKED');
});

/* -------------------------------------------------------------------------- */
/*     Finding 05 (SV-RT-05): Unrestricted Executable Upload & Filename       */
/* -------------------------------------------------------------------------- */

test('Finding 05 (SV-RT-05): blocks executable uploads (including trailing dot bypass) and sets sandboxed download headers', async () => {
  const app = createApp({ enableRateLimit: false });

  await request(app)
    .post('/api/auth/register')
    .send({ email: 'file05@local.test', password: 'VictimPass1!' })
    .expect(201);
  const loginRes = await request(app)
    .post('/api/auth/login')
    .send({ email: 'file05@local.test', password: 'VictimPass1!' })
    .expect(200);
  const token = loginRes.body.accessToken;

  // Executable .sh and trailing-dot bypass .sh. must both be rejected
  await request(app)
    .post('/api/files/upload')
    .set('Authorization', `Bearer ${token}`)
    .attach('file', Buffer.from('#!/bin/sh\necho pwned\n'), 'evil-payload.sh')
    .expect(400);

  await request(app)
    .post('/api/files/upload')
    .set('Authorization', `Bearer ${token}`)
    .attach('file', Buffer.from('#!/bin/sh\necho pwned\n'), 'evil-payload.sh.')
    .expect(400);

  // Safe file with traversal/special chars gets sanitized and served with sandboxed CSP
  const safeUpload = await request(app)
    .post('/api/files/upload')
    .set('Authorization', `Bearer ${token}`)
    .attach('file', Buffer.from('safe document payload'), '..\\..\\report final.txt')
    .expect(201);
  assert.equal(safeUpload.body.file.filename, 'report final.txt');

  const dlRes = await request(app)
    .get(`/api/files/${safeUpload.body.file.id}/download`)
    .set('Authorization', `Bearer ${token}`)
    .expect(200);
  assert.equal(dlRes.headers['content-disposition'], 'attachment; filename="report%20final.txt"');
  assert.match(dlRes.headers['content-security-policy'], /sandbox/);
});

/* -------------------------------------------------------------------------- */
/*     Finding 06 (SV-RT-06): Audit Log Secret Leakage & Cross-User Exposure  */
/* -------------------------------------------------------------------------- */

test('Finding 06 (SV-RT-06): recursively redacts audit secrets and isolates non-admin GET /api/audit', async () => {
  const { sanitizeDetails } = require('../src/audit/audit-chain');
  const scrubbed = JSON.parse(sanitizeDetails({
    error: 'Failed',
    nested: { attemptedPassword: 'SecretValue1!', apiKey: 'Key123!' },
    list: [{ recoveryCode: 'ABCD-1234' }]
  }));
  assert.equal(scrubbed.nested.attemptedPassword, '[REDACTED]');
  assert.equal(scrubbed.nested.apiKey, '[REDACTED]');
  assert.equal(scrubbed.list[0].recoveryCode, '[REDACTED]');

  const app = createApp({ enableRateLimit: false });
  const victimReg = await request(app)
    .post('/api/auth/register')
    .send({ email: 'victim06@local.test', password: 'VictimPass1!' })
    .expect(201);
  const victimId = victimReg.body.user.id;

  // Trigger a failed login for victim
  await request(app)
    .post('/api/auth/login')
    .send({ email: 'victim06@local.test', password: 'WrongTypedPwd1!' })
    .expect(401);

  // Attacker standard user cannot query victim's audit records even via ?actorId=
  await request(app)
    .post('/api/auth/register')
    .send({ email: 'attacker06@local.test', password: 'Attacker1!' })
    .expect(201);
  const attackerLogin = await request(app)
    .post('/api/auth/login')
    .send({ email: 'attacker06@local.test', password: 'Attacker1!' })
    .expect(200);

  const auditRes = await request(app)
    .get(`/api/audit?action=AUTH_LOGIN_FAILED&actorId=${victimId}`)
    .set('Authorization', `Bearer ${attackerLogin.body.accessToken}`)
    .expect(200);

  assert.equal(auditRes.body.logs.length, 0);
});

/* -------------------------------------------------------------------------- */
/*                     Phase 9: Security Report API                           */
/* -------------------------------------------------------------------------- */

test('Phase 9 Security Report: requires authentication and returns all 6 resolved findings', async () => {
  const app = createApp({ enableRateLimit: false });

  await request(app).get('/api/security-report').expect(401);

  await request(app)
    .post('/api/auth/register')
    .send({ email: 'auditor09@local.test', password: 'AuditorPass1!' })
    .expect(201);
  const loginRes = await request(app)
    .post('/api/auth/login')
    .send({ email: 'auditor09@local.test', password: 'AuditorPass1!' })
    .expect(200);

  const reportRes = await request(app)
    .get('/api/security-report')
    .set('Authorization', `Bearer ${loginRes.body.accessToken}`)
    .expect(200);

  assert.equal(reportRes.body.posture.score, 100);
  assert.equal(reportRes.body.posture.status, 'HARDENED');
  assert.equal(reportRes.body.posture.totalFindings, 6);
  assert.equal(reportRes.body.posture.resolvedFindings, 6);
  assert.equal(reportRes.body.posture.openFindings, 0);
  assert.equal(reportRes.body.controls.auditChainIntact, true);
  assert.equal(reportRes.body.findings.length, 6);
  assert.ok(reportRes.body.findings.every((f) => f.hasEvidenceDoc && f.status === 'RESOLVED'));
});
