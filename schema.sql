-- খামার ও ঘের হিসাব প্রো v4 - Cloudflare D1 (SQLite)
-- নতুন ইনস্টলের জন্য। এই ফাইলে DROP TABLE নেই, তাই আবার চালালেও ডেটা মুছবে না।
-- পুরনো (v1) ডাটাবেস আপগ্রেড করতে migrations/001_upgrade_from_v1.sql ব্যবহার করুন।

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT UNIQUE NOT NULL,
  pin TEXT NOT NULL DEFAULT '',            -- পুরনো সংস্করণের জন্য; এখন সবসময় ফাঁকা
  pin_hash TEXT,                           -- pbkdf2$আইটারেশন$salt$hash
  must_change_pin INTEGER NOT NULL DEFAULT 1,
  role TEXT NOT NULL CHECK(role IN ('admin', 'manager', 'staff')),
  assigned_unit TEXT NOT NULL DEFAULT 'all',
  reports_to INTEGER DEFAULT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'inactive')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,             -- মিলিসেকেন্ড
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  phone TEXT PRIMARY KEY,
  fails INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS farm_units (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  unit_key TEXT UNIQUE NOT NULL,
  unit_name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'other',      -- duck | chicken | goat | gher | other
  active INTEGER NOT NULL DEFAULT 1,
  current_stock INTEGER NOT NULL DEFAULT 0,
  total_dead INTEGER NOT NULL DEFAULT 0,
  last_updated TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  unit TEXT NOT NULL,
  type TEXT NOT NULL CHECK(type IN ('income', 'expense', 'capex')),
  category TEXT NOT NULL,
  unit_mode TEXT NOT NULL DEFAULT 'qty' CHECK(unit_mode IN ('qty', 'weight', 'dual', 'lump')),
  qty REAL DEFAULT 0,
  weight_kg REAL DEFAULT 0,
  rate REAL DEFAULT 0,
  total_amount REAL NOT NULL,
  paid_amount REAL NOT NULL,
  due_amount REAL NOT NULL DEFAULT 0,
  party_name TEXT DEFAULT '',
  note TEXT DEFAULT '',
  gps_location TEXT DEFAULT '',
  photo_data TEXT DEFAULT '',
  stock_effect TEXT NOT NULL DEFAULT '' CHECK(stock_effect IN ('', 'in', 'out')),
  paid_initial REAL NOT NULL DEFAULT 0,     -- এন্ট্রির সময় নগদ; পরে বাকি আদায় due_payments-এ
  batch_id INTEGER,
  corrects_id INTEGER,                      -- কোন এন্ট্রি সংশোধন করে এটি তৈরি
  correction_reason TEXT DEFAULT '',
  client_ref TEXT,
  entered_by INTEGER NOT NULL,
  verified_by INTEGER DEFAULT NULL,
  approved_by INTEGER DEFAULT NULL,
  status TEXT NOT NULL DEFAULT 'pending_verify' CHECK(status IN ('pending_verify', 'pending_approve', 'approved', 'void')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tx_status ON transactions(status, id);
CREATE INDEX IF NOT EXISTS idx_tx_unit ON transactions(unit, status);
CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(entered_by, status);
CREATE UNIQUE INDEX IF NOT EXISTS ux_tx_ref ON transactions(entered_by, client_ref) WHERE client_ref IS NOT NULL;

CREATE TABLE IF NOT EXISTS investments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  unit TEXT NOT NULL DEFAULT 'all',
  investor_name TEXT NOT NULL,
  entry_type TEXT NOT NULL CHECK(entry_type IN ('invest', 'withdraw')),
  amount REAL NOT NULL,
  purpose TEXT DEFAULT '',
  note TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS mortality_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  unit TEXT NOT NULL,
  event_type TEXT NOT NULL CHECK(event_type IN ('death', 'birth')),
  count INTEGER NOT NULL,
  estimated_loss REAL DEFAULT 0,
  reason TEXT DEFAULT '',
  gps_location TEXT DEFAULT '',
  photo_data TEXT DEFAULT '',
  batch_id INTEGER,
  client_ref TEXT,
  entered_by INTEGER NOT NULL,
  verified_by INTEGER DEFAULT NULL,
  approved_by INTEGER DEFAULT NULL,
  status TEXT NOT NULL DEFAULT 'pending_verify' CHECK(status IN ('pending_verify', 'pending_approve', 'approved', 'void')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_mort_status ON mortality_logs(status, id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_mort_ref ON mortality_logs(entered_by, client_ref) WHERE client_ref IS NOT NULL;

CREATE TABLE IF NOT EXISTS cash_transfers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  from_user_id INTEGER NOT NULL,
  to_user_id INTEGER NOT NULL,
  amount REAL NOT NULL,
  note TEXT DEFAULT '',
  confirmed INTEGER NOT NULL DEFAULT 0,
  confirmed_at TEXT DEFAULT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tr_from ON cash_transfers(from_user_id, confirmed);
CREATE INDEX IF NOT EXISTS idx_tr_to ON cash_transfers(to_user_id, confirmed);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  action TEXT NOT NULL,
  target_table TEXT NOT NULL,
  target_id INTEGER,
  details TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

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

-- ===== v4: পিন পুনরুদ্ধার, গুদাম, বেতন, অংশীদার =====
CREATE TABLE IF NOT EXISTS recovery_codes (
  user_id INTEGER PRIMARY KEY,
  code_hash TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS stock_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL DEFAULT 'feed' CHECK(kind IN ('feed', 'medicine', 'other')),
  unit TEXT NOT NULL,
  kg_per_unit REAL NOT NULL DEFAULT 1,
  min_level REAL NOT NULL DEFAULT 0,
  current_qty REAL NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS stock_moves (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_id INTEGER NOT NULL,
  date TEXT NOT NULL,
  move_type TEXT NOT NULL CHECK(move_type IN ('in', 'out', 'adjust')),
  qty REAL NOT NULL,
  unit TEXT NOT NULL DEFAULT '',
  batch_id INTEGER,
  note TEXT DEFAULT '',
  client_ref TEXT,
  entered_by INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'ok' CHECK(status IN ('ok', 'void')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sm_item ON stock_moves(item_id, status);
CREATE INDEX IF NOT EXISTS idx_sm_batch ON stock_moves(batch_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_sm_ref ON stock_moves(entered_by, client_ref) WHERE client_ref IS NOT NULL;

CREATE TABLE IF NOT EXISTS workers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT DEFAULT '',
  title TEXT DEFAULT '',
  unit TEXT NOT NULL DEFAULT '',
  monthly_salary REAL NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS worker_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  worker_id INTEGER NOT NULL,
  date TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('accrual', 'advance', 'payment')),
  month TEXT NOT NULL,
  amount REAL NOT NULL,
  tx_id INTEGER,
  note TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'ok' CHECK(status IN ('ok', 'void')),
  entered_by INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_wl_worker ON worker_ledger(worker_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS ux_wl_accrual ON worker_ledger(worker_id, month) WHERE kind = 'accrual' AND status = 'ok';

CREATE TABLE IF NOT EXISTS partners (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  share_percent REAL NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS profit_payouts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  partner_id INTEGER NOT NULL,
  date TEXT NOT NULL,
  amount REAL NOT NULL,
  note TEXT DEFAULT '',
  invest_id INTEGER,
  status TEXT NOT NULL DEFAULT 'ok' CHECK(status IN ('ok', 'void')),
  created_by INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- ===== প্রাথমিক ডেটা =====
-- ডিফল্ট পিন (মালিক 1234, প্রধান কর্মী 1111, কর্মী 2222) হ্যাশ করা আছে।
-- প্রথম লগইনেই অ্যাপ নতুন পিন দিতে বাধ্য করবে।
INSERT OR IGNORE INTO users (id, name, phone, pin, pin_hash, must_change_pin, role, assigned_unit, reports_to) VALUES
  (1, 'মালিক (Admin)', '01700000001', '', 'pbkdf2$50000$8964c700d61be12b8980fee871e66228$628580d0681c736d98331d4111defd5e7ac412f73177b64891a16231410df18f', 1, 'admin', 'all', NULL),
  (2, 'রহিম (প্রধান কর্মী)', '01700000002', '', 'pbkdf2$50000$fd13686a12d9c169f74a7af4d9de7ccc$d9cfde595eee9228458d96a6fa2e367ec9a753dd7f7a95e5ecae42bced8c484f', 1, 'manager', 'all', 1),
  (3, 'করিম (জুনিয়র কর্মী)', '01700000003', '', 'pbkdf2$50000$6ec4add3d0c3c50c780113960458d527$8cfb332b3ddf59665428b835e0b1029393ca7f0fb56a63fc42bc83a2b9ed0cc3', 1, 'staff', 'all', 2);

INSERT OR IGNORE INTO farm_units (unit_key, unit_name, kind, current_stock, total_dead) VALUES
  ('duck', 'হাঁস খামার', 'duck', 300, 0),
  ('chicken', 'মুরগি খামার', 'chicken', 500, 0),
  ('goat', 'ছাগল খামার', 'goat', 25, 0),
  ('gher', 'মাছের ঘের', 'gher', 10000, 0);

INSERT INTO investments (date, unit, investor_name, entry_type, amount, purpose, note)
  SELECT date('now'), 'all', 'মালিক (নিজস্ব মূলধন)', 'invest', 500000, 'প্রাথমিক খামার ও ঘের মূলধন', 'শুরুর ফান্ড'
  WHERE NOT EXISTS (SELECT 1 FROM investments);

-- ===== v5: পানির মান, নমুনা ওজন =====
CREATE TABLE IF NOT EXISTS water_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  unit TEXT NOT NULL,
  batch_id INTEGER,
  do_mgl REAL,
  temp_c REAL,
  ph REAL,
  note TEXT DEFAULT '',
  client_ref TEXT,
  status TEXT NOT NULL DEFAULT 'ok' CHECK(status IN ('ok', 'void')),
  entered_by INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_water_date ON water_logs(date, unit);
CREATE UNIQUE INDEX IF NOT EXISTS ux_water_ref ON water_logs(entered_by, client_ref) WHERE client_ref IS NOT NULL;

CREATE TABLE IF NOT EXISTS growth_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  date TEXT NOT NULL,
  unit TEXT NOT NULL,
  batch_id INTEGER NOT NULL,
  sample_count INTEGER NOT NULL,
  total_weight_kg REAL NOT NULL,
  avg_g REAL NOT NULL,
  note TEXT DEFAULT '',
  client_ref TEXT,
  status TEXT NOT NULL DEFAULT 'ok' CHECK(status IN ('ok', 'void')),
  entered_by INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_growth_batch ON growth_samples(batch_id, date);
CREATE UNIQUE INDEX IF NOT EXISTS ux_growth_ref ON growth_samples(entered_by, client_ref) WHERE client_ref IS NOT NULL;

-- ===== v6: পশুর ট্যাগ ও ওজন =====
CREATE TABLE IF NOT EXISTS animals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  unit TEXT NOT NULL,
  tag TEXT NOT NULL,
  sex TEXT NOT NULL DEFAULT 'U' CHECK(sex IN ('M', 'F', 'U')),
  source TEXT NOT NULL DEFAULT 'bought' CHECK(source IN ('bought', 'born')),
  acquired_date TEXT NOT NULL,
  mother_id INTEGER,
  purchase_price REAL NOT NULL DEFAULT 0,
  purchase_tx_id INTEGER,
  batch_id INTEGER,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'sold', 'dead', 'void')),
  status_date TEXT,
  sale_price REAL NOT NULL DEFAULT 0,
  sale_tx_id INTEGER,
  note TEXT DEFAULT '',
  client_ref TEXT,
  entered_by INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_animal_tag ON animals(unit, tag) WHERE status <> 'void';
CREATE INDEX IF NOT EXISTS idx_animal_mother ON animals(mother_id);

CREATE TABLE IF NOT EXISTS animal_weights (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  animal_id INTEGER NOT NULL,
  unit TEXT NOT NULL,
  date TEXT NOT NULL,
  weight_kg REAL NOT NULL,
  note TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'ok' CHECK(status IN ('ok', 'void')),
  entered_by INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_aw_animal ON animal_weights(animal_id, date);
