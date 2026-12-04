-- MF Panel hybrid storage schema
-- Apply this file to a Cloudflare D1 database before enabling the D1 binding.
-- KV remains the compatibility/cache layer until the migration is verified.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'multi' CHECK (type IN ('single', 'multi')),
  region TEXT NOT NULL DEFAULT '',
  exp INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created INTEGER NOT NULL,
  quota_bytes INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_users_created ON users(created DESC);
CREATE INDEX IF NOT EXISTS idx_users_exp ON users(exp);
CREATE INDEX IF NOT EXISTS idx_users_region ON users(region);

CREATE TABLE IF NOT EXISTS subscriptions (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  created INTEGER NOT NULL,
  exp INTEGER NOT NULL DEFAULT 0,
  quota_bytes INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);

CREATE INDEX IF NOT EXISTS idx_subscriptions_exp ON subscriptions(exp);

CREATE TABLE IF NOT EXISTS servers (
  tag TEXT PRIMARY KEY,
  address TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 443,
  proxyip TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS daily_usage (
  day TEXT NOT NULL,
  user_id TEXT NOT NULL,
  upload_bytes INTEGER NOT NULL DEFAULT 0,
  download_bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, user_id)
);

CREATE INDEX IF NOT EXISTS idx_daily_usage_user_day ON daily_usage(user_id, day DESC);

CREATE TABLE IF NOT EXISTS panel_settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL DEFAULT 'admin',
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL DEFAULT '',
  entity_id TEXT NOT NULL DEFAULT '',
  details_json TEXT NOT NULL DEFAULT '{}',
  created INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_entity ON audit_logs(entity_type, entity_id, created DESC);

CREATE TABLE IF NOT EXISTS migration_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated INTEGER NOT NULL
);
