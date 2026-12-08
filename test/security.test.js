const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const { Client } = require('pg');
const { createApp } = require('../src/app');
const { pool } = require('../src/db/pool');
const { verifyChain } = require('../src/audit');

function extractCsrf(html) {
  const match = html.match(/name="_csrf"\s+value="([^"]+)"/);
  if (!match) {
    throw new Error('CSRF token not found in HTML');
  }
  return match[1];
}

async function signupUser(app, email, password) {
  const agent = request.agent(app);
  const getRes = await agent.get('/signup');
  assert.equal(getRes.status, 200);
  const csrf = extractCsrf(getRes.text);

  const postRes = await agent
    .post('/signup')
    .type('form')
    .send({ _csrf: csrf, email, password });
  assert.equal(postRes.status, 302);

  const loginPage = await agent.get('/login');
  const loginRes = await agent
    .post('/login')
    .type('form')
    .send({ _csrf: extractCsrf(loginPage.text), email, password });
  assert.equal(loginRes.status, 302);
  return agent;
}

test('TrustVault security guarantees (G1-G5)', async (t) => {
  const app = createApp();
  const suffix = Date.now();
  const password = 'TestPassword123!';

  const emails = {
    owner: `owner-${suffix}@example.com`,
    viewer: `viewer-${suffix}@example.com`,
    downloader: `downloader-${suffix}@example.com`,
    stranger: `stranger-${suffix}@example.com`,
    admin: `admin-${suffix}@example.com`,
  };

  let ownerAgent;
  let viewerAgent;
  let downloaderAgent;
  let strangerAgent;
  let adminAgent;
  let docId;

  t.after(async () => {
    await pool.end();
  });

  await t.test('setup users (signup cannot create admin)', async () => {
    ownerAgent = await signupUser(app, emails.owner, password);
    viewerAgent = await signupUser(app, emails.viewer, password);
    downloaderAgent = await signupUser(app, emails.downloader, password);
    strangerAgent = await signupUser(app, emails.stranger, password);
    adminAgent = await signupUser(app, emails.admin, password);

    // Promote admin directly in DB
    await pool.query("UPDATE users SET role = 'admin' WHERE email = $1", [emails.admin]);

    const roleCheck = await pool.query('SELECT role FROM users WHERE email = $1', [emails.owner]);
    assert.equal(roleCheck.rows[0].role, 'user');
  });

  await t.test('owner uploads a private document', async () => {
    const page = await ownerAgent.get('/documents');
    assert.equal(page.status, 200);
    const csrf = extractCsrf(page.text);

    const uploadRes = await ownerAgent
      .post('/documents/upload')
      .field('_csrf', csrf)
      .attach('file', Buffer.from('Secret TrustVault content'), 'secret.txt');
    assert.equal(uploadRes.status, 302);

    const docsRes = await pool.query(
      'SELECT id FROM documents WHERE owner_id = (SELECT id FROM users WHERE email = $1) ORDER BY created_at DESC LIMIT 1',
      [emails.owner]
    );
    assert.equal(docsRes.rowCount, 1);
    docId = docsRes.rows[0].id;
  });

  await t.test('G1: stranger and admin cannot view or download unshared document (404)', async () => {
    const sView = await strangerAgent.get(`/documents/${docId}/view`);
    assert.equal(sView.status, 404);

    const sDl = await strangerAgent.get(`/documents/${docId}/download`);
    assert.equal(sDl.status, 404);

    const aView = await adminAgent.get(`/documents/${docId}/view`);
    assert.equal(aView.status, 404);

    const aDl = await adminAgent.get(`/documents/${docId}/download`);
    assert.equal(aDl.status, 404);
  });

  await t.test('G3: viewer can view (with security headers) but cannot download (403); HEAD rejected (405)', async () => {
    const managePage = await ownerAgent.get(`/documents/${docId}/manage`);
    assert.equal(managePage.status, 200);
    const csrf = extractCsrf(managePage.text);

    const shareViewer = await ownerAgent
      .post(`/documents/${docId}/share`)
      .type('form')
      .send({ _csrf: csrf, email: emails.viewer, permission: 'view' });
    assert.equal(shareViewer.status, 302);

    const shareDownloader = await ownerAgent
      .post(`/documents/${docId}/share`)
      .type('form')
      .send({ _csrf: csrf, email: emails.downloader, permission: 'download' });
    assert.equal(shareDownloader.status, 302);

    const vView = await viewerAgent.get(`/documents/${docId}/view`);
    assert.equal(vView.status, 200);
    assert.equal(vView.headers['cache-control'], 'no-store');
    assert.equal(vView.headers['x-content-type-options'], 'nosniff');
    assert.equal(vView.headers.etag, undefined);

    const vDl = await viewerAgent.get(`/documents/${docId}/download`);
    assert.equal(vDl.status, 403);

    const vHead = await viewerAgent.head(`/documents/${docId}/view`);
    assert.equal(vHead.status, 405);

    const dDl = await downloaderAgent.get(`/documents/${docId}/download`);
    assert.equal(dDl.status, 200);
  });

  await t.test('G4: only owner or admin can share, revoke, or delete', async () => {
    const vPage = await viewerAgent.get('/documents');
    const vCsrf = extractCsrf(vPage.text);

    const vShare = await viewerAgent
      .post(`/documents/${docId}/share`)
      .type('form')
      .send({ _csrf: vCsrf, email: emails.stranger, permission: 'view' });
    assert.equal(vShare.status, 403);

    const vDelete = await viewerAgent
      .post(`/documents/${docId}/delete`)
      .type('form')
      .send({ _csrf: vCsrf });
    assert.equal(vDelete.status, 403);

    const sPage = await strangerAgent.get('/documents');
    const sCsrf = extractCsrf(sPage.text);
    const sShare = await strangerAgent
      .post(`/documents/${docId}/share`)
      .type('form')
      .send({ _csrf: sCsrf, email: emails.stranger, permission: 'view' });
    assert.equal(sShare.status, 404);

    const sDelete = await strangerAgent
      .post(`/documents/${docId}/delete`)
      .type('form')
      .send({ _csrf: sCsrf });
    assert.equal(sDelete.status, 404);

    const active = await pool.query(
      'SELECT id FROM shares WHERE document_id = $1 AND revoked_at IS NULL LIMIT 1',
      [docId]
    );
    const sRevoke = await strangerAgent
      .post(`/documents/${docId}/revoke`)
      .type('form')
      .send({ _csrf: sCsrf, shareId: active.rows[0].id });
    assert.equal(sRevoke.status, 404);
  });

  await t.test('CSRF: POST without a token is refused (403)', async () => {
    const res = await ownerAgent.post(`/documents/${docId}/delete`).type('form').send({});
    assert.equal(res.status, 403);
  });

  await t.test('G2: revoked user is refused immediately (404)', async () => {
    const shareRes = await pool.query(
      `SELECT id FROM shares
       WHERE document_id = $1
         AND shared_with_user_id = (SELECT id FROM users WHERE email = $2)
         AND revoked_at IS NULL`,
      [docId, emails.downloader]
    );
    assert.equal(shareRes.rowCount, 1);
    const shareId = shareRes.rows[0].id;

    const managePage = await ownerAgent.get(`/documents/${docId}/manage`);
    const csrf = extractCsrf(managePage.text);

    const revokeRes = await ownerAgent
      .post(`/documents/${docId}/revoke`)
      .type('form')
      .send({ _csrf: csrf, shareId });
    assert.equal(revokeRes.status, 302);

    const dViewAfter = await downloaderAgent.get(`/documents/${docId}/view`);
    assert.equal(dViewAfter.status, 404);

    const dDlAfter = await downloaderAgent.get(`/documents/${docId}/download`);
    assert.equal(dDlAfter.status, 404);
  });

  await t.test('G5: audit log is complete, append-only, and hash chain verifies', async () => {
    const chain = await verifyChain();
    assert.equal(chain.valid, true);
    assert.ok(chain.count >= 10);

    await assert.rejects(
      () => pool.query("UPDATE audit_log SET outcome = 'tampered' WHERE id = 1"),
      /audit_log is append-only|permission denied/
    );

    await assert.rejects(
      () => pool.query('DELETE FROM audit_log WHERE id = 1'),
      /audit_log is append-only|permission denied/
    );
  });

  await t.test('G5: an edit made by the database owner is detected', async () => {
    const owner = new Client({ connectionString: process.env.DATABASE_MIGRATE_URL });
    await owner.connect();
    try {
      // Everything here is rolled back, so the real log is never changed.
      await owner.query('BEGIN');
      await owner.query('ALTER TABLE audit_log DISABLE TRIGGER trg_audit_log_no_update_delete');
      await owner.query(
        "UPDATE audit_log SET outcome = 'tampered' WHERE id = (SELECT max(id) FROM audit_log)"
      );
      const chain = await verifyChain(owner);
      assert.equal(chain.valid, false);
      assert.equal(chain.reason, 'entry_hash mismatch');
    } finally {
      await owner.query('ROLLBACK');
      await owner.end();
    }
  });
});
