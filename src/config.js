require('dotenv').config();

const config = {
  port: Number(process.env.PORT) || 3000,
  nodeEnv: process.env.NODE_ENV || 'development',
  databaseUrl: process.env.DATABASE_URL || '',
  databaseMigrateUrl: process.env.DATABASE_MIGRATE_URL || process.env.DATABASE_URL || '',
  sessionSecret: process.env.SESSION_SECRET || '',
  auditSecret: process.env.AUDIT_SECRET || '',
};

if (config.nodeEnv === 'production') {
  for (const name of ['DATABASE_URL', 'SESSION_SECRET', 'AUDIT_SECRET']) {
    if (!process.env[name]) {
      throw new Error(`${name} must be set in production`);
    }
  }
}

module.exports = config;
