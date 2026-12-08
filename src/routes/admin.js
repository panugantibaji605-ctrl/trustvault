const express = require('express');
const { requireAuth, requireAdmin } = require('../middleware/auth');
const { verifyChain } = require('../audit');

const router = express.Router();

router.get('/admin/audit/verify', requireAuth, requireAdmin, async (req, res, next) => {
  try {
    const verification = await verifyChain();
    res.render('admin-verify', { verification });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
