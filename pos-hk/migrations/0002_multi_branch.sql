-- HK POS Multi-Restaurant / Multi-Branch foundation.
-- Existing live restaurant is migrated into organization 1 / branch 1.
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
UPDATE staff SET org_id=1, branch_id=1;
UPDATE staff SET is_owner=1
WHERE id=(SELECT id FROM staff WHERE role='manager' ORDER BY id LIMIT 1);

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
INSERT OR IGNORE INTO tenant_kv(org_id,branch_id,k,v,u,who)
SELECT 1,1,k,v,u,who FROM kv WHERE k<>'qr_tables';

CREATE TABLE IF NOT EXISTS tenant_backups (
  branch_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  data TEXT NOT NULL,
  t INTEGER NOT NULL,
  PRIMARY KEY(branch_id,day)
);
INSERT OR IGNORE INTO tenant_backups(branch_id,day,data,t)
SELECT 1,day,data,t FROM backups;

CREATE TABLE IF NOT EXISTS branch_counters (
  org_id INTEGER NOT NULL,
  branch_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY(branch_id,day)
);
INSERT OR IGNORE INTO branch_counters(org_id,branch_id,day,n)
SELECT 1,1,day,n FROM counters;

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
INSERT OR IGNORE INTO qr_tables(org_id,branch_id,table_name,token,active,created_at)
SELECT 1,1,
       json_extract(j.value,'$.table'),
       json_extract(j.value,'$.token'),
       COALESCE(json_extract(j.value,'$.active'),1),
       COALESCE(json_extract(j.value,'$.createdAt'),unixepoch()*1000)
FROM kv, json_each(kv.v) AS j
WHERE kv.k='qr_tables';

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

-- Preserve existing QR security warnings from the original single-branch table.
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
INSERT OR IGNORE INTO tenant_qr_security_events
  (org_id,branch_id,token_hash,table_name,created_at,status,detail,request_id,fingerprint,order_id)
SELECT 1,1,token_hash,table_name,created_at,status,detail,request_id,fingerprint,order_id
FROM qr_security_events;
