# Threat Model & Security Controls (THREATS.md)

This document lists the threats considered in TrustVault, the implemented defence, the automated test in `test/security.test.js` that proves it, and known limitations.

| Attack / Threat | Defence Implemented | Test Proving It (`test/security.test.js`) |
|---|---|---|
| **IDOR / Guessing document IDs** | `authorizeDocument()` in `src/authz.js` checks ownership or active share in PostgreSQL on every request; returns `404` for unshared or missing documents. | `G1: stranger and admin cannot view or download unshared document (404)` |
| **Access after revocation** | `POST /documents/:id/revoke` sets `revoked_at = now()`; `authorizeDocument()` filters `revoked_at IS NULL` on every request with no caching. | `G2: revoked user is refused immediately (404)` |
| **Privilege escalation (view -> download)** | `authorizeDocument()` distinguishes `view` vs `download` permissions and returns `403` when a `view` user requests `/download`. | `G3: viewer can view (with security headers) but cannot download (403); HEAD rejected (405)` |
| **Unauthorised share / revoke / delete** | `authorizeDocument()` restricts `share`, `revoke`, and `delete` to the document owner or `admin`. | `G4: only owner or admin can share, revoke, or delete` |
| **Admin reading private user files** | `authorizeDocument()` does not grant `admin` access to `view` or `download` unless explicitly shared. | `G1: stranger and admin cannot view or download unshared document (404)` |
| **Self-signup as admin** | `POST /signup` hardcodes `role = 'user'`; admins can only be created via `scripts/create-admin.js`. | `setup users (signup cannot create admin)` |
| **Audit log tampering / deletion** | `audit_log` has `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers, the app role only has `SELECT, INSERT` on `audit_log`, and `src/audit.js` chains entries with HMAC-SHA256 + `pg_advisory_xact_lock`. | `G5: audit log is complete, append-only, and hash chain verifies`; `G5: an edit made by the database owner is detected` |
| **CSRF on state-changing routes** | Synchronizer token in `src/middleware/csrf.js` verified with `crypto.timingSafeEqual` on all `POST` routes (after `multer` on `/documents/upload`). | `CSRF: POST without a token is refused (403)` |
| **Browser/proxy caching & MIME sniffing** | File routes reject `HEAD` (`405`), disable `ETag`, and set `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. | `G3: viewer can view (with security headers) but cannot download (403); HEAD rejected (405)` |

## Known Limitations
- **Removal of newest entries**: The hash chain cannot detect that the most recent entries were deleted by the database owner, because the remaining chain is still valid.
- **View-only is not copy protection**: A viewer's browser receives the file bytes, so the viewer can still save or screenshot them.
- **Email enumeration**: Signup and share responses reveal whether an email is registered.
- **Database owner compromise**: A party with the `DATABASE_MIGRATE_URL` (owner) credentials and `AUDIT_SECRET` could disable triggers and rewrite the hash chain.
- **Rate limiting scope**: `express-rate-limit` on `/login` uses in-memory storage per process; in a multi-instance deployment, a shared store (e.g., Redis) would be needed.
- **Soft-deleted documents**: Deleted documents set `deleted_at` and revoke shares, but `bytea` content remains in PostgreSQL until purged by a separate maintenance job.
