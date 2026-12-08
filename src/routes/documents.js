const path = require('path');
const express = require('express');
const multer = require('multer');
const { query, withTransaction } = require('../db/pool');
const { requireAuth } = require('../middleware/auth');
const { verifyCsrf } = require('../middleware/csrf');
const { detectAllowedFileType } = require('../fileType');
const { logAudit } = require('../audit');
const { authorizeDocument } = require('../authz');

const router = express.Router();

const MAX_FILE_SIZE = 5 * 1024 * 1024;
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_FILE_SIZE },
});

function sanitizeFilename(name) {
  const base = path.basename(String(name || 'document')).replace(/[^\w.\- ]+/g, '_');
  return base.slice(0, 180) || 'document';
}

router.get('/documents', requireAuth, async (req, res, next) => {
  try {
    const result = await query(
      `SELECT id, filename, mime_type, size_bytes, created_at
       FROM documents
       WHERE owner_id = $1 AND deleted_at IS NULL
       ORDER BY created_at DESC`,
      [req.user.id]
    );
    res.render('my-documents', { documents: result.rows, error: null });
  } catch (err) {
    next(err);
  }
});

router.get('/shared', requireAuth, async (req, res, next) => {
  try {
    const result = await query(
      `SELECT d.id, d.filename, d.mime_type, d.size_bytes, s.permission, s.created_at AS shared_at, u.email AS owner_email
       FROM shares s
       JOIN documents d ON d.id = s.document_id
       JOIN users u ON u.id = d.owner_id
       WHERE s.shared_with_user_id = $1
         AND s.revoked_at IS NULL
         AND d.deleted_at IS NULL
       ORDER BY s.created_at DESC`,
      [req.user.id]
    );
    res.render('shared-with-me', { documents: result.rows });
  } catch (err) {
    next(err);
  }
});

router.post(
  '/documents/upload',
  requireAuth,
  (req, res, next) => {
    upload.single('file')(req, res, (err) => {
      if (err) {
        if (err.code === 'LIMIT_FILE_SIZE') {
          return res.status(400).send('File exceeds 5 MB limit.');
        }
        return res.status(400).send('Upload failed.');
      }
      next();
    });
  },
  verifyCsrf,
  async (req, res, next) => {
    try {
      if (!req.file) {
        return res.status(400).send('No file uploaded.');
      }

      const detected = detectAllowedFileType(req.file.buffer);
      if (!detected.ok) {
        return res.status(400).send('Unsupported file type. Only PDF, PNG, JPEG, and TXT are allowed.');
      }

      const filename = sanitizeFilename(req.file.originalname);

      await withTransaction(async (client) => {
        const insertRes = await client.query(
          `INSERT INTO documents (owner_id, filename, mime_type, size_bytes, content)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id`,
          [req.user.id, filename, detected.mimeType, req.file.size, req.file.buffer]
        );
        const docId = insertRes.rows[0].id;

        await logAudit(client, {
          actorId: req.user.id,
          action: 'upload',
          targetType: 'document',
          targetId: docId,
          outcome: 'success',
          ip: req.ip,
          userAgent: req.get('user-agent'),
          metadata: {
            filename,
            mimeType: detected.mimeType,
            sizeBytes: req.file.size,
          },
        });
      });

      res.redirect('/documents');
    } catch (err) {
      next(err);
    }
  }
);

router.head('/documents/:id/view', (req, res) => {
  res.status(405).send('Method Not Allowed');
});

router.head('/documents/:id/download', (req, res) => {
  res.status(405).send('Method Not Allowed');
});

async function handleFileAccess(req, res, next, mode) {
  const isDownload = mode === 'download';
  const requiredAction = isDownload ? 'download' : 'view';

  try {
    const outcome = await withTransaction(async (client) => {
      const auth = await authorizeDocument(client, req.user, req.params.id, requiredAction);
      if (!auth.allowed) {
        await logAudit(client, {
          actorId: req.user.id,
          action: requiredAction,
          targetType: 'document',
          targetId: req.params.id,
          outcome: 'refused',
          ip: req.ip,
          userAgent: req.get('user-agent'),
          metadata: { reason: auth.reason },
        });
        return { allowed: false, status: auth.status };
      }

      const contentRes = await client.query(
        'SELECT content FROM documents WHERE id = $1 AND deleted_at IS NULL',
        [auth.doc.id]
      );
      if (contentRes.rowCount === 0) {
        return { allowed: false, status: 404 };
      }

      await logAudit(client, {
        actorId: req.user.id,
        action: requiredAction,
        targetType: 'document',
        targetId: auth.doc.id,
        outcome: 'success',
        ip: req.ip,
        userAgent: req.get('user-agent'),
        metadata: { via: auth.via },
      });

      return {
        allowed: true,
        doc: auth.doc,
        content: contentRes.rows[0].content,
      };
    });

    if (!outcome.allowed) {
      return res.status(outcome.status).send(outcome.status === 403 ? 'Forbidden' : 'Not Found');
    }

    const disposition = isDownload ? 'attachment' : 'inline';
    res.set('Cache-Control', 'no-store');
    res.set('X-Content-Type-Options', 'nosniff');
    res.set('Content-Type', outcome.doc.mime_type);
    res.set('Content-Disposition', `${disposition}; filename="${outcome.doc.filename}"`);
    res.removeHeader('ETag');
    res.removeHeader('Accept-Ranges');
    return res.status(200).send(outcome.content);
  } catch (err) {
    next(err);
  }
}

router.get('/documents/:id/view', requireAuth, (req, res, next) => {
  handleFileAccess(req, res, next, 'view');
});

router.get('/documents/:id/download', requireAuth, (req, res, next) => {
  handleFileAccess(req, res, next, 'download');
});

router.get('/documents/:id/manage', requireAuth, async (req, res, next) => {
  try {
    const auth = await authorizeDocument({ query }, req.user, req.params.id, 'share');
    if (!auth.allowed) {
      return res.status(auth.status).send(auth.status === 403 ? 'Forbidden' : 'Not Found');
    }

    const sharesRes = await query(
      `SELECT s.id, s.permission, s.created_at, u.email AS shared_with_email
       FROM shares s
       JOIN users u ON u.id = s.shared_with_user_id
       WHERE s.document_id = $1 AND s.revoked_at IS NULL
       ORDER BY s.created_at DESC`,
      [auth.doc.id]
    );

    res.render('manage-document', {
      doc: auth.doc,
      shares: sharesRes.rows,
      error: null,
    });
  } catch (err) {
    next(err);
  }
});

router.post('/documents/:id/share', requireAuth, verifyCsrf, async (req, res, next) => {
  try {
    const targetEmail = String(req.body.email || '').trim().toLowerCase();
    const permission = String(req.body.permission || '');

    if (!targetEmail || !['view', 'download'].includes(permission)) {
      return res.status(400).send('Valid email and permission (view or download) are required.');
    }

    const result = await withTransaction(async (client) => {
      const auth = await authorizeDocument(client, req.user, req.params.id, 'share');
      if (!auth.allowed) {
        await logAudit(client, {
          actorId: req.user.id,
          action: 'share',
          targetType: 'document',
          targetId: req.params.id,
          outcome: 'refused',
          ip: req.ip,
          userAgent: req.get('user-agent'),
          metadata: { reason: auth.reason, targetEmail },
        });
        return { allowed: false, status: auth.status };
      }

      const userRes = await client.query(
        'SELECT id FROM users WHERE email = $1',
        [targetEmail]
      );
      if (userRes.rowCount === 0) {
        return { allowed: true, errorStatus: 400, errorMessage: 'User not found.' };
      }

      const targetUserId = userRes.rows[0].id;
      if (targetUserId === auth.doc.owner_id) {
        return { allowed: true, errorStatus: 400, errorMessage: 'Cannot share with document owner.' };
      }

      const existingShare = await client.query(
        `SELECT id FROM shares
         WHERE document_id = $1 AND shared_with_user_id = $2 AND revoked_at IS NULL`,
        [auth.doc.id, targetUserId]
      );

      if (existingShare.rowCount > 0) {
        await client.query(
          'UPDATE shares SET permission = $1 WHERE id = $2',
          [permission, existingShare.rows[0].id]
        );
      } else {
        await client.query(
          `INSERT INTO shares (document_id, shared_with_user_id, permission, created_by)
           VALUES ($1, $2, $3, $4)`,
          [auth.doc.id, targetUserId, permission, req.user.id]
        );
      }

      await logAudit(client, {
        actorId: req.user.id,
        action: 'share',
        targetType: 'document',
        targetId: auth.doc.id,
        outcome: 'success',
        ip: req.ip,
        userAgent: req.get('user-agent'),
        metadata: { sharedWithUserId: targetUserId, targetEmail, permission },
      });

      return { allowed: true };
    });

    if (!result.allowed) {
      return res.status(result.status).send(result.status === 403 ? 'Forbidden' : 'Not Found');
    }
    if (result.errorStatus) {
      return res.status(result.errorStatus).send(result.errorMessage);
    }

    res.redirect(`/documents/${req.params.id}/manage`);
  } catch (err) {
    next(err);
  }
});

router.post('/documents/:id/revoke', requireAuth, verifyCsrf, async (req, res, next) => {
  try {
    const shareId = String(req.body.shareId || '');
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(shareId)) {
      return res.status(400).send('Invalid share id.');
    }

    const result = await withTransaction(async (client) => {
      const auth = await authorizeDocument(client, req.user, req.params.id, 'revoke');
      if (!auth.allowed) {
        await logAudit(client, {
          actorId: req.user.id,
          action: 'revoke',
          targetType: 'document',
          targetId: req.params.id,
          outcome: 'refused',
          ip: req.ip,
          userAgent: req.get('user-agent'),
          metadata: { reason: auth.reason, shareId },
        });
        return { allowed: false, status: auth.status };
      }

      const revokeRes = await client.query(
        `UPDATE shares
         SET revoked_at = now()
         WHERE id = $1 AND document_id = $2 AND revoked_at IS NULL
         RETURNING id, shared_with_user_id`,
        [shareId, auth.doc.id]
      );

      if (revokeRes.rowCount > 0) {
        await logAudit(client, {
          actorId: req.user.id,
          action: 'revoke',
          targetType: 'document',
          targetId: auth.doc.id,
          outcome: 'success',
          ip: req.ip,
          userAgent: req.get('user-agent'),
          metadata: {
            shareId,
            revokedUserId: revokeRes.rows[0].shared_with_user_id,
          },
        });
      }

      return { allowed: true };
    });

    if (!result.allowed) {
      return res.status(result.status).send(result.status === 403 ? 'Forbidden' : 'Not Found');
    }

    res.redirect(`/documents/${req.params.id}/manage`);
  } catch (err) {
    next(err);
  }
});

router.post('/documents/:id/delete', requireAuth, verifyCsrf, async (req, res, next) => {
  try {
    const result = await withTransaction(async (client) => {
      const auth = await authorizeDocument(client, req.user, req.params.id, 'delete');
      if (!auth.allowed) {
        await logAudit(client, {
          actorId: req.user.id,
          action: 'delete',
          targetType: 'document',
          targetId: req.params.id,
          outcome: 'refused',
          ip: req.ip,
          userAgent: req.get('user-agent'),
          metadata: { reason: auth.reason },
        });
        return { allowed: false, status: auth.status };
      }

      await client.query(
        'UPDATE documents SET deleted_at = now() WHERE id = $1 AND deleted_at IS NULL',
        [auth.doc.id]
      );

      await client.query(
        'UPDATE shares SET revoked_at = now() WHERE document_id = $1 AND revoked_at IS NULL',
        [auth.doc.id]
      );

      await logAudit(client, {
        actorId: req.user.id,
        action: 'delete',
        targetType: 'document',
        targetId: auth.doc.id,
        outcome: 'success',
        ip: req.ip,
        userAgent: req.get('user-agent'),
        metadata: { filename: auth.doc.filename },
      });

      return { allowed: true };
    });

    if (!result.allowed) {
      return res.status(result.status).send(result.status === 403 ? 'Forbidden' : 'Not Found');
    }

    res.redirect('/documents');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
