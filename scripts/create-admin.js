const bcrypt = require('bcryptjs');
const { pool } = require('../src/db/pool');

async function main() {
  const email = String(process.argv[2] || '').trim().toLowerCase();
  const password = String(process.argv[3] || '');

  if (!email || !password || password.length < 8) {
    console.error('Usage: node scripts/create-admin.js <email> <password (min 8 chars)>');
    process.exit(1);
  }

  const passwordHash = await bcrypt.hash(password, 12);

  await pool.query(
    `INSERT INTO users (email, password_hash, role)
     VALUES ($1, $2, 'admin')
     ON CONFLICT (email) DO UPDATE
       SET password_hash = EXCLUDED.password_hash,
           role = 'admin'`,
    [email, passwordHash]
  );

  console.log(`Admin user ready: ${email}`);
  await pool.end();
}

main().catch((err) => {
  console.error('Failed to create admin:', err);
  process.exit(1);
});
