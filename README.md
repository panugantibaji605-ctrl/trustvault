# TrustVault

A secure document-sharing web app. Files are private by default, every permission is checked on the server, and security actions are recorded in a tamper-evident audit log.

**Live app:** https://trustvault-rkji.onrender.com

The app runs on a free hosting plan and sleeps when idle, so the first request can take about a minute.

**Stack:** Node.js, Express, EJS, PostgreSQL (Neon), hosted on Render.

## Try it

1. Sign up two accounts, A and B (use two different browsers), and log in to each.
2. As A, open **My Documents** and upload a PDF, PNG, JPEG or TXT file (up to 5 MB).
3. As A, open **Share / Manage** and share it with B's email as **View only**.
4. As B, open **Shared With Me** and view the file. Add `/download` in place of `/view` in the URL: it returns `403`.
5. As A, revoke B. As B, reload the view URL: it returns `404`.
6. As A, open **Audit Log** to see the recorded actions.

## Permissions

| User | View | Download | Share, revoke, delete |
| --- | --- | --- | --- |
| Owner | Yes | Yes | Yes |
| Shared: download | Yes | Yes | No |
| Shared: view | Yes | No | No |
| Not shared or revoked | No | No | No |
| Admin (not shared) | No | No | Yes |

No access or a missing document returns `404`. Access without enough permission returns `403`.

An admin can read all audit entries and verify the chain. The app has no admin screen for finding other users' documents; admin share, revoke and delete work by document id.

## Security design

- **Authorisation:** `src/authz.js` reads the database on every request, with no caching.
- **Accounts:** bcrypt password hashes, sessions stored in PostgreSQL, session regenerated at login, `httpOnly` and `sameSite=lax` cookies (`secure` in production), CSRF tokens, login rate limit, `helmet` headers.
- **Files:** stored in the database, type checked from file content, no public URLs.
- **Audit log:** HMAC-SHA256 hash chain (`src/audit.js`). Database triggers block `UPDATE`, `DELETE` and `TRUNCATE`, and the app's database role can only `SELECT` and `INSERT` on it.

See [THREATS.md](THREATS.md) for attacks considered, the tests, and known limitations.

## Local setup

You need Node.js and a PostgreSQL database.

1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy `.env.example` to `.env` and set:

   | Variable | Purpose |
   | --- | --- |
   | `DATABASE_URL` | Restricted app role `trustvault_app` |
   | `DATABASE_MIGRATE_URL` | Database owner, used for migrations and one test |
   | `SESSION_SECRET` | Long random string |
   | `AUDIT_SECRET` | Long random string; changing it invalidates the audit chain |

3. Create the tables:
   ```bash
   npm run migrate
   ```
4. As the database owner, create the app role:
   ```sql
   CREATE ROLE trustvault_app WITH LOGIN PASSWORD 'REPLACE_WITH_STRONG_PASSWORD';
   GRANT USAGE ON SCHEMA public TO trustvault_app;
   GRANT SELECT, INSERT, UPDATE, DELETE ON users, sessions, documents, shares TO trustvault_app;
   GRANT SELECT, INSERT ON audit_log TO trustvault_app;
   GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq TO trustvault_app;
   ```
5. Start the app, then open http://localhost:3000:
   ```bash
   npm start
   ```
6. Optional, create an admin:
   ```bash
   npm run create-admin admin@example.com "YourStrongPassword"
   ```

On Windows PowerShell, if scripts are blocked, use `npm.cmd` instead of `npm`.

## Tests

```bash
npm test
```

Run tests only against a separate test database. They create accounts, including an admin, with a password that is visible in the code.

## Deployment

See [DEPLOY.md](DEPLOY.md).
