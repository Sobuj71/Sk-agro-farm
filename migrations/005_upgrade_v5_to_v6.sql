-- v5 থেকে v6: পশুর আলাদা রেকর্ড (ট্যাগ, ওজন, বাচ্চা)। শুধু নতুন টেবিল।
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
