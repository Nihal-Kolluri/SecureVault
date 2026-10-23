const express = require('express');
const { getDatabase } = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { requireRole, ROLES } = require('../gateway/rbac');
const { recordAudit, AUDIT_ACTIONS } = require('../audit/service');
const { getActiveKek, getKekVersions } = require('../crypto/key-manager');
const { getBucketName } = require('../storage/minio');

const router = express.Router();

// All admin routes require authentication and ADMIN role
router.use(requireAuth);
router.use(requireRole(ROLES.ADMIN));

/**
 * GET /api/admin/users
 * Returns list of all registered users
 */
router.get('/users', (req, res) => {
  const db = getDatabase();
  const users = db.prepare('SELECT id, email, role, mfa_enabled, created_at, updated_at FROM users').all();
  return res.status(200).json({ users });
});

/**
 * PUT /api/admin/users/:id/role
 * Changes user role (admin, manager, user)
 */
router.put('/users/:id/role', (req, res) => {
  const { role } = req.body || {};
  if (!role || !Object.values(ROLES).includes(role)) {
    return res.status(400).json({ error: `Invalid role. Allowed roles: ${Object.values(ROLES).join(', ')}` });
  }

  const db = getDatabase();
  const user = db.prepare('SELECT id, email, role FROM users WHERE id = ?').get(req.params.id);
  if (!user) {
    return res.status(404).json({ error: 'User not found.' });
  }

  const previousRole = user.role;
  const now = new Date().toISOString();
  db.prepare('UPDATE users SET role = ?, updated_at = ? WHERE id = ?').run(role, now, req.params.id);

  const updated = db.prepare('SELECT id, email, role FROM users WHERE id = ?').get(req.params.id);

  recordAudit({
    action: AUDIT_ACTIONS.USER_ROLE_CHANGE,
    req,
    resourceType: 'user',
    resourceId: req.params.id,
    details: {
      targetUserId: req.params.id,
      targetEmail: user.email,
      previousRole,
      newRole: role
    }
  });

  return res.status(200).json({ user: updated });
});

/**
 * GET /api/admin/stats
 * Returns system security, user telemetry, and vault metrics
 */
router.get('/stats', (req, res) => {
  const db = getDatabase();
  const users = db.prepare('SELECT role, mfa_enabled FROM users').all();
  const totalUsers = users.length;
  const adminCount = users.filter((u) => u.role === ROLES.ADMIN).length;
  const managerCount = users.filter((u) => u.role === ROLES.MANAGER).length;
  const userCount = users.filter((u) => u.role === ROLES.USER).length;
  const mfaEnabledCount = users.filter((u) => u.mfa_enabled === 1).length;

  const vaultItemsCount = db.prepare('SELECT COUNT(*) as count FROM vault_items').get().count;
  const vaultVersionsCount = db.prepare('SELECT COUNT(*) as count FROM vault_item_versions').get().count;
  const vaultFilesCount = db.prepare('SELECT COUNT(*) as count FROM vault_files').get().count;
  const totalBytesRow = db.prepare('SELECT SUM(size_bytes) as total FROM vault_files').get();
  const totalFileSizeBytes = totalBytesRow && totalBytesRow.total ? totalBytesRow.total : 0;

  const totalSessionsCount = db.prepare('SELECT COUNT(*) as count FROM sessions').get().count;
  const activeSessionsCount = db.prepare('SELECT COUNT(*) as count FROM sessions WHERE is_revoked = 0').get().count;

  const auditCountRow = db.prepare('SELECT COUNT(*) as count FROM audit_logs').get();
  const totalAuditEvents = auditCountRow ? auditCountRow.count : 0;
  const latestAudit = db.prepare('SELECT entry_hash, sequence, timestamp FROM audit_logs ORDER BY sequence DESC LIMIT 1').get();

  const activeKek = getActiveKek();
  const registeredKekVersions = getKekVersions();

  return res.status(200).json({
    users: {
      total: totalUsers,
      admins: adminCount,
      managers: managerCount,
      standardUsers: userCount,
      mfaEnabled: mfaEnabledCount,
      mfaAdoptionPercent: totalUsers > 0 ? Math.round((mfaEnabledCount / totalUsers) * 100) : 0
    },
    vault: {
      totalItems: vaultItemsCount,
      totalVersions: vaultVersionsCount,
      totalFiles: vaultFilesCount,
      totalFileSizeBytes
    },
    sessions: {
      total: totalSessionsCount,
      active: activeSessionsCount
    },
    audit: {
      totalEvents: totalAuditEvents,
      headHash: latestAudit ? latestAudit.entry_hash : '0000000000000000000000000000000000000000000000000000000000000000',
      lastEventAt: latestAudit ? latestAudit.timestamp : null
    },
    crypto: {
      activeKekVersion: activeKek.version,
      registeredKekVersions,
      algorithm: 'AES-256-GCM',
      keyDerivation: 'Argon2id',
      auditHash: 'SHA-256'
    },
    storage: {
      bucket: getBucketName(),
      status: 'online'
    }
  });
});

module.exports = router;
