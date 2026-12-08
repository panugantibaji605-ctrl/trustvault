const crypto = require('crypto');

function csrfToken(req, res, next) {
  if (!req.session) {
    return next(new Error('Session is required for CSRF protection'));
  }
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  res.locals.csrfToken = req.session.csrfToken;
  next();
}

function verifyCsrf(req, res, next) {
  const sessionToken = req.session && req.session.csrfToken;
  const submittedToken =
    (req.body && req.body._csrf) || req.get('x-csrf-token') || '';

  if (
    typeof sessionToken !== 'string' ||
    typeof submittedToken !== 'string' ||
    sessionToken.length === 0 ||
    submittedToken.length !== sessionToken.length
  ) {
    return res.status(403).send('Invalid CSRF token');
  }

  const a = Buffer.from(sessionToken, 'utf8');
  const b = Buffer.from(submittedToken, 'utf8');
  if (!crypto.timingSafeEqual(a, b)) {
    return res.status(403).send('Invalid CSRF token');
  }

  next();
}

module.exports = {
  csrfToken,
  verifyCsrf,
};
