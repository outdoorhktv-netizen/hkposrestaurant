-- HK POS Multi-Restaurant / Multi-Branch fresh initialization.
-- IMPORTANT: This intentionally deletes all existing test data from the original POS.
-- It preserves the existing table structures, then creates a clean HQ organization
-- and its first branch. The first account is created later via /api/setup as HQ Owner.

-- Clear all existing application data. Do not touch Cloudflare's internal _cf_KV table.
DELETE FROM staff;
DELETE FROM orders;
DELETE FROM audit;
DELETE FROM kv;
DELETE FROM backups;
DELETE FROM counters;

-- Reset generated IDs for a clean test-to-production start.
DELETE FROM sqlite_sequence WHERE name IN ('staff','orders','audit');

CREATE TABLE IF NOT EXISTS organizations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  brand_name TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS branches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id INTEGER NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  code TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  UNIQUE(org_id, code)
);

INSERT OR IGNORE INTO organizations(id,name,brand_name,active,created_at)
VALUES(1,'總公司','港式餐廳',1,unixepoch()*1000);
INSERT OR IGNORE INTO branches(id,org_id,name,code,active,created_at)
VALUES(1,1,'總店','MAIN',1,unixepoch()*1000);

ALTER TABLE staff ADD COLUMN org_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE staff ADD COLUMN branch_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE staff ADD COLUMN is_owner INTEGER NOT NULL DEFAULT 0;

ALTER TABLE orders ADD COLUMN org_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE orders ADD COLUMN branch_id INTEGER NOT NULL DEFAULT 1;
CREATE INDEX IF NOT EXISTS orders_branch_day ON orders(branch_id,day);
CREATE INDEX IF NOT EXISTS orders_org_branch_time ON orders(org_id,branch_id,t);

ALTER TABLE audit ADD COLUMN org_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE audit ADD COLUMN branch_id INTEGER NOT NULL DEFAULT 1;
CREATE INDEX IF NOT EXISTS audit_branch_time ON audit(branch_id,t);

CREATE TABLE IF NOT EXISTS tenant_kv (
  org_id INTEGER NOT NULL,
  branch_id INTEGER NOT NULL,
  k TEXT NOT NULL,
  v TEXT NOT NULL,
  u INTEGER NOT NULL,
  who TEXT,
  PRIMARY KEY(branch_id,k)
);

CREATE TABLE IF NOT EXISTS tenant_backups (
  branch_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  data TEXT NOT NULL,
  t INTEGER NOT NULL,
  PRIMARY KEY(branch_id,day)
);

CREATE TABLE IF NOT EXISTS branch_counters (
  org_id INTEGER NOT NULL,
  branch_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY(branch_id,day)
);

CREATE TABLE IF NOT EXISTS qr_tables (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id INTEGER NOT NULL,
  branch_id INTEGER NOT NULL,
  table_name TEXT NOT NULL,
  token TEXT NOT NULL UNIQUE,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  UNIQUE(branch_id,table_name)
);

CREATE TABLE IF NOT EXISTS tenant_qr_security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  org_id INTEGER NOT NULL,
  branch_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL,
  table_name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  status TEXT NOT NULL,
  detail TEXT DEFAULT '',
  request_id TEXT UNIQUE,
  fingerprint TEXT,
  order_id INTEGER
);
CREATE INDEX IF NOT EXISTS tenant_qr_security_branch_time ON tenant_qr_security_events(branch_id,created_at);

-- Keep an empty compatibility table for older code paths; no test events are migrated.
CREATE TABLE IF NOT EXISTS qr_security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL,
  table_name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  status TEXT NOT NULL,
  detail TEXT DEFAULT '',
  request_id TEXT UNIQUE,
  fingerprint TEXT,
  order_id INTEGER
);
DELETE FROM qr_security_events;
DELETE FROM sqlite_sequence WHERE name IN ('qr_tables','tenant_qr_security_events','qr_security_events');
