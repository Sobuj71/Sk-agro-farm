-- v4 থেকে v5: শুধু নতুন টেবিল (ডেটা অক্ষত থাকে)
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
