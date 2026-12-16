-- v2 থেকে v3-তে আপগ্রেড (ডেটা মুছবে না)। v1 হলে আগে 001 চালান।
--   npx wrangler d1 execute farm-gher-hisab-db --remote --file=./migrations/002_upgrade_v2_to_v3.sql
-- আগে ব্যাকআপ নিন: npx wrangler d1 export farm-gher-hisab-db --remote --output=backup.sql

ALTER TABLE farm_units ADD COLUMN kind TEXT NOT NULL DEFAULT 'other';
ALTER TABLE farm_units ADD COLUMN active INTEGER NOT NULL DEFAULT 1;
UPDATE farm_units SET kind = unit_key WHERE unit_key IN ('duck', 'chicken', 'goat', 'gher');

ALTER TABLE transactions ADD COLUMN paid_initial REAL NOT NULL DEFAULT 0;
ALTER TABLE transactions ADD COLUMN batch_id INTEGER;
ALTER TABLE transactions ADD COLUMN corrects_id INTEGER;
ALTER TABLE transactions ADD COLUMN correction_reason TEXT DEFAULT '';
UPDATE transactions SET paid_initial = paid_amount;
ALTER TABLE mortality_logs ADD COLUMN batch_id INTEGER;
CREATE INDEX IF NOT EXISTS idx_tx_batch ON transactions(batch_id);


-- ব্যাচ / মৌসুম
CREATE TABLE IF NOT EXISTS batches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  unit TEXT NOT NULL,
  name TEXT NOT NULL,
  start_date TEXT NOT NULL,
  end_date TEXT,
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'closed')),
  initial_qty INTEGER NOT NULL DEFAULT 0,
  note TEXT DEFAULT '',
  created_by INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- বাকি আদায় / পরিশোধ
CREATE TABLE IF NOT EXISTS due_payments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tx_id INTEGER NOT NULL,
  date TEXT NOT NULL,
  amount REAL NOT NULL,
  note TEXT DEFAULT '',
  client_ref TEXT,
  entered_by INTEGER NOT NULL,
  verified_by INTEGER DEFAULT NULL,
  approved_by INTEGER DEFAULT NULL,
  status TEXT NOT NULL DEFAULT 'pending_verify' CHECK(status IN ('pending_verify', 'pending_approve', 'approved', 'void')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_pay_tx ON due_payments(tx_id, status);
CREATE INDEX IF NOT EXISTS idx_pay_status ON due_payments(status, id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_pay_ref ON due_payments(entered_by, client_ref) WHERE client_ref IS NOT NULL;

-- দৈনিক লগ (ডিম উৎপাদন, খাদ্য ব্যবহার, গড় ওজন)
CREATE TABLE IF NOT EXISTS daily_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  unit TEXT NOT NULL,
  batch_id INTEGER,
  log_type TEXT NOT NULL CHECK(log_type IN ('egg', 'feed_used', 'avg_weight', 'note')),
  value REAL NOT NULL DEFAULT 0,
  note TEXT DEFAULT '',
  client_ref TEXT,
  entered_by INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_dlog_date ON daily_logs(date, unit);
CREATE UNIQUE INDEX IF NOT EXISTS ux_dlog_ref ON daily_logs(entered_by, client_ref) WHERE client_ref IS NOT NULL;

-- টিকা / ওষুধ / কাজের রিমাইন্ডার
CREATE TABLE IF NOT EXISTS reminders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  unit TEXT NOT NULL DEFAULT 'all',
  due_date TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'done')),
  created_by INTEGER NOT NULL,
  done_by INTEGER,
  done_at TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_rem_status ON reminders(status, due_date);

-- দিন শেষে ক্যাশ মিলানো
CREATE TABLE IF NOT EXISTS cash_closings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  expected REAL NOT NULL,
  counted REAL NOT NULL,
  diff REAL NOT NULL,
  note TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_close_user ON cash_closings(user_id, id);
