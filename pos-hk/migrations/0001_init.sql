-- 員工 / 角色
CREATE TABLE staff (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('manager','cashier','kitchen')),
  pin_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  fails INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

-- 設定文件:menu / stock / cash
CREATE TABLE kv (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL,
  u INTEGER NOT NULL,
  who TEXT
);

-- 訂單(一張單一行,詳細內容放喺 data JSON)
CREATE TABLE orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  day TEXT NOT NULL,
  t INTEGER NOT NULL,
  u INTEGER NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX orders_day ON orders(day);
CREATE INDEX orders_u ON orders(u);

-- 每日單號計數器(原子遞增,避免單號重複)
CREATE TABLE counters (
  day TEXT PRIMARY KEY,
  n INTEGER NOT NULL
);

-- 每日自動備份(menu / stock / cash)
CREATE TABLE backups (
  day TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  t INTEGER NOT NULL
);

-- 操作紀錄
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  t INTEGER NOT NULL,
  staff TEXT,
  action TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX audit_t ON audit(t);
