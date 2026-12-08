# Deploying TrustVault (Neon + Render)

## 1. Set Up Neon (PostgreSQL)

1. Create a free project in [Neon](https://neon.tech).
2. Copy the **owner** connection string (e.g., `postgres://neondb_owner:...@.../neondb?sslmode=require`).
3. Run the database migrations from your local machine (or Render Shell) using the owner connection:
   ```powershell
   $env:DATABASE_MIGRATE_URL="postgres://neondb_owner:...@.../neondb?sslmode=require"
   npm run migrate
   ```
4. In the Neon SQL Editor (as the owner), create the restricted application role so the running app can only `SELECT` and `INSERT` on `audit_log`:
   ```sql
   CREATE ROLE trustvault_app WITH LOGIN PASSWORD 'REPLACE_WITH_STRONG_PASSWORD';
   GRANT USAGE ON SCHEMA public TO trustvault_app;
   GRANT SELECT, INSERT, UPDATE, DELETE ON users, sessions, documents, shares TO trustvault_app;
   GRANT SELECT, INSERT ON audit_log TO trustvault_app;
   GRANT USAGE, SELECT ON SEQUENCE audit_log_id_seq TO trustvault_app;
   ```
5. Build the restricted `DATABASE_URL` by replacing the user/password in your Neon connection string with `trustvault_app:REPLACE_WITH_STRONG_PASSWORD`.

## 2. Deploy to Render

1. Push your repository to GitHub (keep it private until submission).
2. In [Render](https://render.com), click **New +** -> **Blueprint** (or **Web Service**) and connect your GitHub repository.
   - Render will detect `render.yaml` automatically.
3. Set the environment variables in Render:
   - `NODE_ENV`: `production`
   - `DATABASE_URL`: the restricted `trustvault_app` Neon connection string (`?sslmode=require`)
   - `DATABASE_MIGRATE_URL`: the owner Neon connection string (`?sslmode=require`)
   - `SESSION_SECRET`: 32+ byte random hex string
   - `AUDIT_SECRET`: 32+ byte random hex string
4. Deploy and wait for `/health` to return `200 {"status":"ok","db":"ok"}`.
5. Render's free plan has no shell, so create the first admin from your own computer, with `DATABASE_URL` in `.env` pointing to the Neon database:
   ```bash
   npm run create-admin admin@example.com YourStrongAdminPassword!
   ```
