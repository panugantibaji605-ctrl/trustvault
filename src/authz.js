const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Server-side authorization check for document actions.
 * Always reads from the database on every request (no caching).
 *
 * Actions: 'view' | 'download' | 'share' | 'revoke' | 'delete'
 */
async function authorizeDocument(db, user, documentId, requiredAction) {
  if (!user || !UUID_RE.test(String(documentId || ''))) {
    return { allowed: false, status: 404, doc: null, reason: 'not_found' };
  }

  const docRes = await db.query(
    `SELECT id, owner_id, filename, mime_type, size_bytes
     FROM documents
     WHERE id = $1 AND deleted_at IS NULL`,
    [documentId]
  );

  if (docRes.rowCount === 0) {
    return { allowed: false, status: 404, doc: null, reason: 'not_found' };
  }

  const doc = docRes.rows[0];

  if (doc.owner_id === user.id) {
    return { allowed: true, status: 200, doc, via: 'owner' };
  }

  if (
    user.role === 'admin' &&
    (requiredAction === 'share' || requiredAction === 'revoke' || requiredAction === 'delete')
  ) {
    return { allowed: true, status: 200, doc, via: 'admin' };
  }

  const shareRes = await db.query(
    `SELECT permission
     FROM shares
     WHERE document_id = $1
       AND shared_with_user_id = $2
       AND revoked_at IS NULL`,
    [documentId, user.id]
  );

  if (shareRes.rowCount === 0) {
    return { allowed: false, status: 404, doc, reason: 'no_access' };
  }

  const permission = shareRes.rows[0].permission;

  if (requiredAction === 'view') {
    return { allowed: true, status: 200, doc, via: `share:${permission}` };
  }

  if (requiredAction === 'download' && permission === 'download') {
    return { allowed: true, status: 200, doc, via: 'share:download' };
  }

  return { allowed: false, status: 403, doc, reason: 'insufficient_permission' };
}

module.exports = {
  authorizeDocument,
};
