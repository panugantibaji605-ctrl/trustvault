const express = require('express');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const { query, withTransaction } = require('../db/pool');
const { verifyCsrf } = require('../middleware/csrf');
const { logAudit } = require('../audit');

const router = express.Router();

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many login attempts. Please try again later.',
});

function regenerateSession(req, userId) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) return reject(err);
      req.session.userId = userId;
      req.session.save((saveErr) => {
        if (saveErr) return reject(saveErr);
        resolve();
      });
    });
  });
}

router.get('/signup', (req, res) => {
  if (req.user) return res.redirect('/');
  res.render('signup', { error: null });
});

router.post('/signup', verifyCsrf, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    if (!email || !email.includes('@')) {
      return res.status(400).render('signup', { error: 'Valid email is required.' });
    }
    if (password.length < 8) {
      return res.status(400).render('signup', { error: 'Password must be at least 8 characters.' });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const user = await withTransaction(async (client) => {
      const result = await client.query(
        `INSERT INTO users (email, password_hash, role)
         VALUES ($1, $2, 'user')
         RETURNING id`,
        [email, passwordHash]
      );
      const created = result.rows[0];
      await logAudit(client, {
        actorId: created.id,
        action: 'signup',
        targetType: 'user',
        targetId: created.id,
        outcome: 'success',
        ip: req.ip,
        userAgent: req.get('user-agent'),
      });
      return created;
    });

    await regenerateSession(req, user.id);
    res.redirect('/');
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).render('signup', { error: 'Email is already registered.' });
    }
    next(err);
  }
});

router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/');
  res.render('login', { error: null });
});

router.post('/login', loginLimiter, verifyCsrf, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');

    const result = await query(
      'SELECT id, password_hash FROM users WHERE email = $1',
      [email]
    );

    const user = result.rowCount > 0 ? result.rows[0] : null;
    const valid = user ? await bcrypt.compare(password, user.password_hash) : false;

    if (!user || !valid) {
      await withTransaction(async (client) => {
        await logAudit(client, {
          actorId: user ? user.id : null,
          action: 'login',
          targetType: 'user',
          targetId: user ? user.id : null,
          outcome: 'failure',
          ip: req.ip,
          userAgent: req.get('user-agent'),
          metadata: { email },
        });
      });
      return res.status(401).render('login', { error: 'Invalid email or password.' });
    }

    await withTransaction(async (client) => {
      await logAudit(client, {
        actorId: user.id,
        action: 'login',
        targetType: 'user',
        targetId: user.id,
        outcome: 'success',
        ip: req.ip,
        userAgent: req.get('user-agent'),
      });
    });

    await regenerateSession(req, user.id);
    res.redirect('/');
  } catch (err) {
    next(err);
  }
});

router.post('/logout', verifyCsrf, async (req, res, next) => {
  try {
    const actorId = req.user ? req.user.id : null;
    if (actorId) {
      await withTransaction(async (client) => {
        await logAudit(client, {
          actorId,
          action: 'logout',
          targetType: 'user',
          targetId: actorId,
          outcome: 'success',
          ip: req.ip,
          userAgent: req.get('user-agent'),
        });
      });
    }
    req.session.destroy((err) => {
      if (err) return next(err);
      res.clearCookie('connect.sid');
      res.redirect('/login');
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
