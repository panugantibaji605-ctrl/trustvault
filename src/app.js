const path = require('path');
const express = require('express');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const helmet = require('helmet');
const config = require('./config');
const { pool, query } = require('./db/pool');
const { csrfToken } = require('./middleware/csrf');
const { loadUser, requireAuth } = require('./middleware/auth');
const authRoutes = require('./routes/auth');
const adminRoutes = require('./routes/admin');
const documentRoutes = require('./routes/documents');
const auditRoutes = require('./routes/audit');

function createApp() {
  const app = express();

  app.set('trust proxy', 1);
  app.set('etag', false);
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, '..', 'views'));

  app.use(helmet());
  app.use(express.urlencoded({ extended: false }));

  app.use(
    session({
      store: new pgSession({
        pool,
        tableName: 'sessions',
      }),
      secret: config.sessionSecret || 'dev-insecure-secret-change-me',
      resave: false,
      saveUninitialized: false,
      cookie: {
        httpOnly: true,
        secure: config.nodeEnv === 'production',
        sameSite: 'lax',
        maxAge: 1000 * 60 * 60 * 24,
      },
    })
  );

  app.use(csrfToken);
  app.use(loadUser);

  app.get('/health', async (req, res) => {
    try {
      await query('SELECT 1');
      res.status(200).json({ status: 'ok', db: 'ok' });
    } catch (err) {
      res.status(503).json({ status: 'error', db: 'unreachable' });
    }
  });

  app.use(authRoutes);
  app.use(adminRoutes);
  app.use(documentRoutes);
  app.use(auditRoutes);

  app.get('/', requireAuth, (req, res) => {
    res.render('dashboard');
  });

  return app;
}

module.exports = { createApp };
