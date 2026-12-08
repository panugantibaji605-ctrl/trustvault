const { query } = require('../db/pool');

async function loadUser(req, res, next) {
  res.locals.user = null;
  if (!req.session || !req.session.userId) {
    return next();
  }

  try {
    const result = await query(
      'SELECT id, email, role FROM users WHERE id = $1',
      [req.session.userId]
    );
    if (result.rowCount === 0) {
      req.session.destroy(() => {});
      return next();
    }
    req.user = result.rows[0];
    res.locals.user = req.user;
    next();
  } catch (err) {
    next(err);
  }
}

function requireAuth(req, res, next) {
  if (!req.user) {
    return res.redirect('/login');
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user) {
    return res.redirect('/login');
  }
  if (req.user.role !== 'admin') {
    return res.status(403).send('Forbidden');
  }
  next();
}

module.exports = {
  loadUser,
  requireAuth,
  requireAdmin,
};
