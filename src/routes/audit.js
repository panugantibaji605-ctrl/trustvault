const express = require('express');
const { query } = require('../db/pool');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.get('/audit', requireAuth, async (req, res, next) => {
  try {
    let result;
    if (req.user.role === 'admin') {
      result = await query(
        `SELECT a.id, a.action, a.target_type, a.target_id, a.outcome, a.ip, a.metadata, a.created_at,
                u.email AS actor_email
         FROM audit_log a
         LEFT JOIN users u ON u.id = a.actor_id
         ORDER BY a.id DESC
         LIMIT 200`
      );
    } else {
      result = await query(
        `SELECT a.id, a.action, a.target_type, a.target_id, a.outcome, a.ip, a.metadata, a.created_at,
                u.email AS actor_email
         FROM audit_log a
         LEFT JOIN users u ON u.id = a.actor_id
         WHERE (
           a.target_type = 'document'
           AND a.target_id IN (SELECT id::text FROM documents WHERE owner_id = $1)
         ) OR (
           a.actor_id = $1
           AND a.action IN ('login', 'signup', 'logout')
         )
         ORDER BY a.id DESC
         LIMIT 200`,
        [req.user.id]
      );
    }

    res.render('audit', { entries: result.rows });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
