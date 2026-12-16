-- v1 ডাটাবেস থেকে v2-তে আপগ্রেড (ডেটা মুছবে না)।
-- শুধু একবার চালাবেন:
--   npx wrangler d1 execute farm-gher-hisab-db --remote --file=./migrations/001_upgrade_from_v1.sql
-- চালানোর আগে ব্যাকআপ নিন:
--   npx wrangler d1 export farm-gher-hisab-db --remote --output=backup.sql
--
-- বর্তমান পিনগুলো প্রথম সফল লগইনে নিজে থেকে হ্যাশ হয়ে যাবে এবং
-- সবাইকে নতুন পিন দিতে বলা হবে (must_change_pin = 1)।

ALTER TABLE users ADD COLUMN pin_hash TEXT;
ALTER TABLE users ADD COLUMN must_change_pin INTEGER NOT NULL DEFAULT 1;
ALTER TABLE transactions ADD COLUMN stock_effect TEXT NOT NULL DEFAULT '';
ALTER TABLE transactions ADD COLUMN client_ref TEXT;
ALTER TABLE mortality_logs ADD COLUMN client_ref TEXT;

-- পুরনো এন্ট্রির স্টক-প্রভাব নির্ধারণ (পরে বাতিল করলে উল্টাতে কাজে লাগবে)
UPDATE transactions SET stock_effect = 'in'
  WHERE type = 'expense' AND category = 'বাচ্চা / পোনা ক্রয়'
    AND unit_mode IN ('qty', 'dual') AND qty > 0;
UPDATE transactions SET stock_effect = 'out'
  WHERE type = 'income'
    AND category IN ('মাছ বিক্রি (ঘের)', 'মুরগি বিক্রি', 'হাঁস বিক্রি', 'ছাগল বিক্রি')
    AND unit_mode IN ('qty', 'dual') AND qty > 0;

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
  phone TEXT PRIMARY KEY,
  fails INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_tx_status ON transactions(status, id);
CREATE INDEX IF NOT EXISTS idx_tx_unit ON transactions(unit, status);
CREATE INDEX IF NOT EXISTS idx_tx_user ON transactions(entered_by, status);
CREATE UNIQUE INDEX IF NOT EXISTS ux_tx_ref ON transactions(entered_by, client_ref) WHERE client_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mort_status ON mortality_logs(status, id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_mort_ref ON mortality_logs(entered_by, client_ref) WHERE client_ref IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tr_from ON cash_transfers(from_user_id, confirmed);
CREATE INDEX IF NOT EXISTS idx_tr_to ON cash_transfers(to_user_id, confirmed);
