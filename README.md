# TrustVault

TrustVault is a secure document-sharing web application built with Node.js, Express, EJS, and PostgreSQL.

## Features
- **Authentication**: Signup, login, and logout with `bcryptjs` password hashing, PostgreSQL-backed sessions (`connect-pg-simple`), session regeneration on login, `httpOnly`/`sameSite: 'lax'` cookies (`secure` in production), `helmet`, login rate limiting, and synchronizer CSRF tokens.
- **Private-by-Default Documents**: Files (PDF, PNG, JPEG, TXT up to 5 MB, verified by content bytes) are stored in PostgreSQL `bytea` with no public URLs.
- **Server-Side Authorization (`src/authz.js`)**: Every request queries PostgreSQL directly (no caching). Owners can view, download, share, revoke, and delete. View-only shares cannot download (`403`). Unshared, revoked, or deleted documents return `404`. Admins can share, revoke, delete, and read/verify audit logs, but cannot view or download file content unless shared with them.
- **Tamper-Evident Audit Log (`src/audit.js`)**: Every security-relevant action (and its audit entry) is committed in one transaction using an HMAC-SHA256 hash chain (`AUDIT_SECRET`) serialized with `pg_advisory_xact_lock`. Database triggers block `UPDATE`, `DELETE`, and `TRUNCATE` on `audit_log`, and the app connects with a restricted role that only has `SELECT` and `INSERT` on `audit_log`.

## Local Setup
1. Install dependencies:
   ```powershell
   npm install
   ```
2. Copy `.env.example` to `.env` and configure `DATABASE_URL`, `DATABASE_MIGRATE_URL`, `SESSION_SECRET`, and `AUDIT_SECRET`.
   Create the restricted `trustvault_app` role and its grants as shown in [DEPLOY.md](DEPLOY.md) (after step 3).
   Run tests only against a separate test database: they create accounts, including an admin, with a password that is visible in the code.
3. Run migrations:
   ```powershell
   npm run migrate
   ```
4. Create an admin user:
   ```powershell
   npm run create-admin admin@example.com StrongPassword123!
   ```
5. Start the server:
   ```powershell
   npm start
   ```
6. Run the security test suite:
   ```powershell
   npm test
   ```

## Deployment
See [DEPLOY.md](DEPLOY.md) for Neon and Render deployment instructions.
