-- v3 থেকে v4: শুধু নতুন টেবিল (ডেটা অক্ষত থাকে)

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
