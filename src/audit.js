const crypto = require('crypto');
const config = require('./config');
const { query } = require('./db/pool');

const GENESIS_HASH = '0'.repeat(64);
const AUDIT_LOCK_ID = 918273645;

function getAuditSecret() {
  return config.auditSecret || 'dev-insecure-audit-secret-change-me';
}

// PostgreSQL JSONB does not keep key order, so keys are sorted before hashing.
function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.keys(value).sort().map((key) => [key, sortKeys(value[key])])
    );
  }
  return value;
}

function computeEntryHash({
  prevHash,
  actorId,
  action,
  targetType,
  targetId,
  outcome,
  ip,
  userAgent,
  metadata,
  createdAtIso,
}) {
  const payload = JSON.stringify({
    prevHash,
    actorId: actorId || null,
    action,
    targetType: targetType || null,
    targetId: targetId || null,
    outcome,
    ip: ip || null,
    userAgent: userAgent || null,
    metadata: sortKeys(metadata || {}),
    createdAtIso,
  });

  return crypto
    .createHmac('sha256', getAuditSecret())
    .update(payload)
    .digest('hex');
}

async function logAudit(
  client,
  {
    actorId = null,
    action,
    targetType = null,
    targetId = null,
    outcome,
    ip = null,
    userAgent = null,
    metadata = {},
  }
) {
  await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK_ID]);

  const lastRes = await client.query(
    'SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1'
  );
  const prevHash = lastRes.rowCount > 0 ? lastRes.rows[0].entry_hash : GENESIS_HASH;
  const createdAt = new Date();
  const createdAtIso = createdAt.toISOString();

  const entryHash = computeEntryHash({
    prevHash,
    actorId,
    action,
    targetType,
    targetId: targetId ? String(targetId) : null,
    outcome,
    ip,
    userAgent,
    metadata,
    createdAtIso,
  });

  const insertRes = await client.query(
    `INSERT INTO audit_log
      (actor_id, action, target_type, target_id, outcome, ip, user_agent, metadata, prev_hash, entry_hash, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
     RETURNING id, created_at`,
    [
      actorId,
      action,
      targetType,
      targetId ? String(targetId) : null,
      outcome,
      ip,
      userAgent,
      JSON.stringify(metadata),
      prevHash,
      entryHash,
      createdAt,
    ]
  );

  return insertRes.rows[0];
}

async function verifyChain(db = { query }) {
  const res = await db.query(
    `SELECT id, actor_id, action, target_type, target_id, outcome, ip, user_agent, metadata, prev_hash, entry_hash, created_at
     FROM audit_log
     ORDER BY id ASC`
  );

  let expectedPrevHash = GENESIS_HASH;

  for (const row of res.rows) {
    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        count: res.rows.length,
        brokenAtId: row.id,
        reason: 'prev_hash mismatch',
      };
    }

    const expectedHash = computeEntryHash({
      prevHash: row.prev_hash,
      actorId: row.actor_id,
      action: row.action,
      targetType: row.target_type,
      targetId: row.target_id,
      outcome: row.outcome,
      ip: row.ip,
      userAgent: row.user_agent,
      metadata: row.metadata || {},
      createdAtIso: new Date(row.created_at).toISOString(),
    });

    const a = Buffer.from(row.entry_hash, 'hex');
    const b = Buffer.from(expectedHash, 'hex');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return {
        valid: false,
        count: res.rows.length,
        brokenAtId: row.id,
        reason: 'entry_hash mismatch',
      };
    }

    expectedPrevHash = row.entry_hash;
  }

  return {
    valid: true,
    count: res.rows.length,
    brokenAtId: null,
    reason: null,
  };
}

module.exports = {
  GENESIS_HASH,
  logAudit,
  verifyChain,
};
