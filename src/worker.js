// খামার ও ঘের হিসাব প্রো v3 - Cloudflare Worker + D1
// সব অনুমতি সার্ভারে যাচাই হয়; ক্লায়েন্টের পাঠানো role/user_id বিশ্বাস করা হয় না।

const PBKDF2_ITER = 50000;
const SESSION_MS = 7 * 24 * 3600 * 1000;
const MAX_FAILS = 5;
const LOCK_MS = 10 * 60 * 1000;
const MAX_PHOTO_CHARS = 400000;
const DUMMY_HASH = "pbkdf2$50000$" + "00".repeat(16) + "$" + "00".repeat(32);
const WEAK_PINS = new Set(["1234", "4321", "1212", "0000", "1111", "2222", "12345", "123456", "1234567", "12345678", "0123", "9876"]);

// খাত → স্টক প্রভাব ('in' = বাড়ে, 'out' = কমে, '' = প্রভাব নেই)। এটাই একমাত্র উৎস।
const CATEGORIES = {
  expense: {
    "ফিড / খাবার ক্রয়": "",
    "ওষুধ ও ভ্যাকসিন": "",
    "বাচ্চা / পোনা ক্রয়": "in",
    "চুন, সার ও গ্যাস ট্যাবলেট": "",
    "সেচ ও বিদ্যুৎ বিল": "",
    "কর্মী বেতন ও লেবার": "",
    "কর্মীর অগ্রিম বেতন": "",
    "অন্যান্য খরচ": "",
  },
  income: {
    "মাছ বিক্রি (ঘের)": "out",
    "মুরগি বিক্রি": "out",
    "হাঁস বিক্রি": "out",
    "ছাগল বিক্রি": "out",
    "ডিম বিক্রি": "",
    "অন্যান্য আয়": "",
  },
  capex: {
    "জমি লিজ / হারি": "",
    "ঘর / শেড নির্মাণ": "",
    "ঘেরের পাড় বাঁধা ও নেট": "",
    "পাম্প / যন্ত্রপাতি ক্রয়": "",
  },
};

class HttpError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
const bad = (m) => new HttpError(400, m);

// ---------- ক্রিপ্টো ----------
const enc = new TextEncoder();
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const sha256Hex = async (s) => toHex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

async function pbkdf2(pin, salt, iter) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveBits"]);
  return toHex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, key, 256));
}
async function hashPin(pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `pbkdf2$${PBKDF2_ITER}$${toHex(salt)}$${await pbkdf2(pin, salt, PBKDF2_ITER)}`;
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function verifyPin(pin, stored) {
  const [alg, iter, saltHex, hash] = String(stored).split("$");
  if (alg !== "pbkdf2" || !saltHex || !hash) return false;
  return safeEq(await pbkdf2(pin, fromHex(saltHex), Number(iter)), hash);
}
function newToken() {
  return toHex(crypto.getRandomValues(new Uint8Array(32)));
}

// ---------- যাচাই-সহায়ক ----------
const isDate = (s) => {
  if (typeof s !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(s + "T00:00:00Z");
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
};
const maxDate = () => new Date(Date.now() + 30 * 3600 * 1000).toISOString().slice(0, 10); // ঢাকা সময় + ১ দিন
const round2 = (n) => Math.round(n * 100) / 100;
function numIn(v, name, { min = 0, max = 1e9 } = {}) {
  const n = Number(v ?? 0);
  if (!Number.isFinite(n) || n < min || n > max) throw bad(`${name} সঠিক নয়`);
  return n;
}
function text(v, max, name, required = false) {
  const s = v == null ? "" : String(v).trim();
  if (required && !s) throw bad(`${name} লিখুন`);
  if (s.length > max) throw bad(`${name} অনেক বড় (সর্বোচ্চ ${max} অক্ষর)`);
  return s;
}
function intId(v, name = "আইডি") {
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0) throw bad(`${name} সঠিক নয়`);
  return n;
}
function checkPhoto(p) {
  if (!p) return "";
  if (typeof p !== "string" || p.length > MAX_PHOTO_CHARS || !/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(p)) {
    throw bad("ছবির ফরম্যাট বা সাইজ সঠিক নয়");
  }
  return p;
}
function checkNewPin(pin) {
  const p = String(pin ?? "");
  if (!/^\d{4,8}$/.test(p)) throw bad("পিন ৪ থেকে ৮ সংখ্যার হতে হবে");
  if (WEAK_PINS.has(p) || /^(\d)\1+$/.test(p)) throw bad("পিনটি সহজ অনুমানযোগ্য, অন্য পিন দিন");
  return p;
}
async function readJson(request) {
  if (Number(request.headers.get("content-length") || 0) > 1_000_000) throw new HttpError(413, "ডেটা অনেক বড়");
  try {
    const b = await request.json();
    if (!b || typeof b !== "object" || Array.isArray(b)) throw 0;
    return b;
  } catch {
    throw bad("অবৈধ অনুরোধ");
  }
}

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });

// ---------- ডাটাবেস সহায়ক ----------
const auditStmt = (env, uid, action, table, targetId, details) =>
  env.DB.prepare("INSERT INTO audit_logs (user_id, action, target_table, target_id, details) VALUES (?, ?, ?, ?, ?)").bind(
    uid, action, table, targetId, details
  );
// ঠিক আগের INSERT-এর id ব্যবহার করে (batch-এর ভেতরে)
const auditLastStmt = (env, uid, action, table, details) =>
  env.DB.prepare("INSERT INTO audit_logs (user_id, action, target_table, target_id, details) VALUES (?, ?, ?, last_insert_rowid(), ?)").bind(
    uid, action, table, details
  );
const stockStmt = (env, unit, dStock, dDead = 0) =>
  env.DB.prepare(
    "UPDATE farm_units SET current_stock = current_stock + ?1, total_dead = MAX(0, total_dead + ?2), last_updated = CURRENT_TIMESTAMP WHERE unit_key = ?3 AND current_stock + ?1 >= 0"
  ).bind(dStock, dDead, unit);
async function checkStock(env, unit, dStock) {
  if (dStock >= 0) return;
  const r = await env.DB.prepare("SELECT current_stock FROM farm_units WHERE unit_key = ?").bind(unit).first();
  if (!r || r.current_stock + dStock < 0) throw new HttpError(409, "স্টকে যথেষ্ট সংখ্যা নেই");
}
const txDelta = (effect, qty, sign) => (effect === "in" ? qty : effect === "out" ? -qty : 0) * sign;
const mortDelta = (type, count, sign) =>
  type === "death" ? { s: -count * sign, d: count * sign } : { s: count * sign, d: 0 };

async function walletOf(env, uid) {
  const r = await env.DB.prepare(
    `SELECT
      (SELECT COALESCE(SUM(amount),0) FROM cash_transfers WHERE to_user_id = ?1 AND confirmed = 1) AS received,
      (SELECT COALESCE(SUM(amount),0) FROM cash_transfers WHERE from_user_id = ?1 AND confirmed = 1) AS sent,
      (SELECT COALESCE(SUM(amount),0) FROM cash_transfers WHERE from_user_id = ?1 AND confirmed = 0) AS pending_out,
      (SELECT COALESCE(SUM(paid_initial),0) FROM transactions WHERE entered_by = ?1 AND type = 'income' AND status = 'approved')
        + (SELECT COALESCE(SUM(p.amount),0) FROM due_payments p JOIN transactions t ON t.id = p.tx_id WHERE p.entered_by = ?1 AND p.status = 'approved' AND t.type = 'income') AS cash_in,
      (SELECT COALESCE(SUM(paid_initial),0) FROM transactions WHERE entered_by = ?1 AND type IN ('expense','capex') AND status = 'approved')
        + (SELECT COALESCE(SUM(p.amount),0) FROM due_payments p JOIN transactions t ON t.id = p.tx_id WHERE p.entered_by = ?1 AND p.status = 'approved' AND t.type IN ('expense','capex')) AS cash_out`
  ).bind(uid).first();
  const balance = r.received + r.cash_in - r.sent - r.cash_out;
  return { received: r.received, sent: r.sent, cash_in: r.cash_in, cash_out: r.cash_out, pending_out: r.pending_out, balance, available: balance - r.pending_out };
}

const UNIT_KINDS = ["duck", "chicken", "goat", "gher", "other"];
const LOG_TYPES = ["egg", "feed_used", "avg_weight", "note"];

// কর্মীর নির্ধারিত সেকশনের বাইরে কাজ করা যাবে না
function assertUnitAccess(user, unitKey) {
  if (user.role !== "admin" && user.assigned_unit && user.assigned_unit !== "all" && user.assigned_unit !== unitKey) {
    throw new HttpError(403, "এই সেকশনে কাজ করার অনুমতি আপনার নেই");
  }
}
async function getUnit(env, user, key) {
  const row = await env.DB.prepare("SELECT unit_key, current_stock, active FROM farm_units WHERE unit_key = ?").bind(String(key ?? "")).first();
  if (!row || row.active !== 1) throw bad("সেকশন সঠিক নয়");
  assertUnitAccess(user, row.unit_key);
  return row;
}
async function checkBatch(env, batchId, unitKey, { requireOpen = true } = {}) {
  if (batchId === undefined || batchId === null || batchId === "") return null;
  const id = intId(batchId, "ব্যাচ");
  const row = await env.DB.prepare("SELECT id, unit, status FROM batches WHERE id = ?").bind(id).first();
  if (!row || row.unit !== unitKey) throw bad("ব্যাচ এই সেকশনের নয়");
  if (requireOpen && row.status !== "open") throw bad("ব্যাচটি বন্ধ হয়ে গেছে");
  return id;
}
// মালিক সব যাচাই করতে পারেন; প্রধান কর্মী শুধু নিজের অধীন কর্মীর এন্ট্রি
async function canVerify(env, user, enteredBy) {
  if (user.role === "admin") return true;
  if (user.role !== "manager") return false;
  const r = await env.DB.prepare("SELECT reports_to FROM users WHERE id = ?").bind(enteredBy).first();
  return !!r && r.reports_to === user.id;
}
const roleStatus = (user) =>
  user.role === "admin"
    ? { status: "approved", verifiedBy: user.id, approvedBy: user.id }
    : user.role === "manager"
    ? { status: "pending_approve", verifiedBy: user.id, approvedBy: null }
    : { status: "pending_verify", verifiedBy: null, approvedBy: null };
async function checkStockMulti(env, pairs) {
  const sums = new Map();
  for (const [u, d] of pairs) sums.set(u, (sums.get(u) || 0) + d);
  for (const [u, d] of sums) await checkStock(env, u, d);
}

const userOut = (u) => ({
  id: u.id, name: u.name, phone: u.phone, role: u.role,
  assigned_unit: u.assigned_unit, reports_to: u.reports_to,
  must_change_pin: u.must_change_pin === 1,
});

// ---------- অথেন্টিকেশন ----------
async function authenticate(request, env) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.get("Authorization") || "");
  if (!m) throw new HttpError(401, "লগইন করুন");
  const tokenHash = await sha256Hex(m[1]);
  const user = await env.DB.prepare(
    `SELECT u.id, u.name, u.phone, u.role, u.assigned_unit, u.reports_to, u.must_change_pin
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'active'`
  ).bind(tokenHash, Date.now()).first();
  if (!user) throw new HttpError(401, "সেশন শেষ, আবার লগইন করুন");
  return { user, tokenHash };
}
const requireRole = (ctx, ...roles) => {
  if (!roles.includes(ctx.user.role)) throw new HttpError(403, "এই কাজের অনুমতি নেই");
};

async function login(env, request) {
  const b = await readJson(request);
  const phone = String(b.phone ?? "").trim();
  const pin = String(b.pin ?? "").trim();
  const fail = () => new HttpError(401, "মোবাইল নম্বর বা পিন সঠিক নয়");
  if (!/^\d{6,15}$/.test(phone) || pin.length < 1 || pin.length > 64) throw fail();

  const now = Date.now();
  const att = await env.DB.prepare("SELECT fails, locked_until FROM login_attempts WHERE phone = ?").bind(phone).first();
  if (att && att.locked_until > now) {
    throw new HttpError(429, `অনেকবার ভুল হয়েছে। ${Math.ceil((att.locked_until - now) / 60000)} মিনিট পরে চেষ্টা করুন`);
  }

  const user = await env.DB.prepare("SELECT * FROM users WHERE phone = ?").bind(phone).first();
  let ok = false;
  let legacy = false;
  if (user && user.status === "active" && user.pin_hash) {
    ok = await verifyPin(pin, user.pin_hash);
  } else if (user && user.status === "active" && user.pin) {
    ok = safeEq(pin, user.pin); // v1 থেকে আসা প্লেইন পিন: সফল হলে হ্যাশে রূপান্তর
    legacy = ok;
    await verifyPin(pin, DUMMY_HASH);
  } else {
    await verifyPin(pin, DUMMY_HASH); // সময় সমান রাখতে
  }

  if (!ok) {
    const fails = (att?.fails || 0) + 1;
    const locked = fails >= MAX_FAILS ? now + LOCK_MS : 0;
    await env.DB.prepare(
      "INSERT INTO login_attempts (phone, fails, locked_until) VALUES (?1, ?2, ?3) ON CONFLICT(phone) DO UPDATE SET fails = ?2, locked_until = ?3"
    ).bind(phone, locked ? 0 : fails, locked).run();
    throw fail();
  }

  const token = newToken();
  const stmts = [
    env.DB.prepare("DELETE FROM login_attempts WHERE phone = ?").bind(phone),
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
    env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)").bind(await sha256Hex(token), user.id, now + SESSION_MS),
    auditStmt(env, user.id, "LOGIN", "users", user.id, "লগইন"),
  ];
  if (legacy) {
    stmts.push(env.DB.prepare("UPDATE users SET pin_hash = ?, pin = '', must_change_pin = 1 WHERE id = ?").bind(await hashPin(pin), user.id));
    user.must_change_pin = 1;
  }
  await env.DB.batch(stmts);
  return { token, user: userOut(user) };
}

async function changePin(env, ctx, request) {
  const b = await readJson(request);
  const oldPin = String(b.old_pin ?? "");
  const newPin = checkNewPin(b.new_pin);
  const row = await env.DB.prepare("SELECT pin_hash FROM users WHERE id = ?").bind(ctx.user.id).first();
  if (!row?.pin_hash || !(await verifyPin(oldPin, row.pin_hash))) throw bad("বর্তমান পিন সঠিক নয়");
  if (oldPin === newPin) throw bad("নতুন পিন আগেরটির মতো হতে পারবে না");
  await env.DB.batch([
    env.DB.prepare("UPDATE users SET pin_hash = ?, pin = '', must_change_pin = 0 WHERE id = ?").bind(await hashPin(newPin), ctx.user.id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?").bind(ctx.user.id, ctx.tokenHash),
    auditStmt(env, ctx.user.id, "CHANGE_PIN", "users", ctx.user.id, "পিন পরিবর্তন"),
  ]);
  return { success: true };
}

// ---------- ড্যাশবোর্ড ডেটা ----------
const TX_COLS =
  "id, date, unit, type, category, unit_mode, qty, weight_kg, rate, total_amount, paid_amount, due_amount, party_name, note, gps_location, stock_effect, batch_id, corrects_id, correction_reason, entered_by, verified_by, approved_by, status, created_at, (photo_data <> '') AS has_photo";
const MORT_COLS =
  "id, date, unit, event_type, count, estimated_loss, reason, gps_location, batch_id, entered_by, verified_by, approved_by, status, created_at, (photo_data <> '') AS has_photo";

async function bootstrap(env, ctx) {
  const u = ctx.user;
  const isStaff = u.role === "staff";
  const isAdmin = u.role === "admin";
  const own = isStaff ? " AND entered_by = ?" : "";
  const a = isStaff ? [u.id] : [];

  const usersSql = isStaff
    ? "SELECT id, name, role, status FROM users WHERE status = 'active' ORDER BY id"
    : "SELECT id, name, phone, role, assigned_unit, reports_to, status FROM users ORDER BY id";

  const defs = [
    ["units", "SELECT unit_key, unit_name, kind, active, current_stock, total_dead FROM farm_units ORDER BY id", []],
    ["users", usersSql, []],
    ["pendTx", `SELECT ${TX_COLS} FROM transactions WHERE status IN ('pending_verify','pending_approve')${own} ORDER BY id DESC LIMIT 200`, a],
    ["apprTx", `SELECT ${TX_COLS} FROM transactions WHERE status = 'approved'${own} ORDER BY id DESC LIMIT 100`, a],
    ["pendMort", `SELECT ${MORT_COLS} FROM mortality_logs WHERE status IN ('pending_verify','pending_approve')${own} ORDER BY id DESC LIMIT 200`, a],
    ["apprMort", `SELECT ${MORT_COLS} FROM mortality_logs WHERE status = 'approved'${own} ORDER BY id DESC LIMIT 100`, a],
    ["transfers", isStaff ? "SELECT * FROM cash_transfers WHERE from_user_id = ?1 OR to_user_id = ?1 ORDER BY id DESC LIMIT 100" : "SELECT * FROM cash_transfers ORDER BY id DESC LIMIT 100", isStaff ? [u.id] : []],
    ["sumTx", `SELECT unit, type, SUM(total_amount) AS total, SUM(paid_amount) AS paid, SUM(due_amount) AS due FROM transactions WHERE status = 'approved'${own} GROUP BY unit, type`, a],
    ["sumLoss", `SELECT unit, SUM(estimated_loss) AS loss FROM mortality_logs WHERE status = 'approved' AND event_type = 'death'${own} GROUP BY unit`, a],
    ["investments", isAdmin ? "SELECT * FROM investments ORDER BY id DESC LIMIT 200" : "SELECT 1 WHERE 0", []],
    ["invSum", isAdmin ? "SELECT entry_type, SUM(amount) AS total FROM investments GROUP BY entry_type" : "SELECT 1 WHERE 0", []],
    ["batches", "SELECT id, unit, name, start_date, end_date, status, initial_qty, note FROM batches ORDER BY status ASC, id DESC LIMIT 200", []],
    ["dues", `SELECT id, date, unit, type, category, total_amount, paid_amount, due_amount, party_name, entered_by FROM transactions WHERE status = 'approved' AND due_amount > 0${own} ORDER BY date LIMIT 500`, a],
    [
      "payments",
      `SELECT p.id, p.tx_id, p.date, p.amount, p.note, p.entered_by, p.status, t.party_name, t.type, t.category
       FROM due_payments p JOIN transactions t ON t.id = p.tx_id
       WHERE (p.status IN ('pending_verify','pending_approve') OR p.id IN (SELECT id FROM due_payments ORDER BY id DESC LIMIT 100))${isStaff ? " AND p.entered_by = ?" : ""}
       ORDER BY p.id DESC LIMIT 250`,
      a,
    ],
    ["dailyLogs", `SELECT id, date, unit, batch_id, log_type, value, note, entered_by FROM daily_logs WHERE 1 = 1${own} ORDER BY id DESC LIMIT 100`, a],
    ["reminders", "SELECT id, title, unit, due_date, status, done_by FROM reminders WHERE status = 'open' OR done_at >= datetime('now', '-7 days') ORDER BY status ASC, due_date ASC LIMIT 100", []],
    ["closings", isStaff ? "SELECT * FROM cash_closings WHERE user_id = ? ORDER BY id DESC LIMIT 30" : "SELECT * FROM cash_closings ORDER BY id DESC LIMIT 60", isStaff ? [u.id] : []],
  ];
  const res = await env.DB.batch(defs.map(([, sql, args]) => env.DB.prepare(sql).bind(...args)));
  const r = {};
  defs.forEach(([k], i) => { r[k] = res[i].results; });

  const byUnit = {};
  for (const un of r.units) {
    byUnit[un.unit_key] = {
      income: { total: 0, paid: 0, due: 0 }, expense: { total: 0, paid: 0, due: 0 }, capex: { total: 0, paid: 0, due: 0 }, loss: 0,
    };
  }
  for (const s of r.sumTx) if (byUnit[s.unit]) byUnit[s.unit][s.type] = { total: s.total || 0, paid: s.paid || 0, due: s.due || 0 };
  for (const s of r.sumLoss) if (byUnit[s.unit]) byUnit[s.unit].loss = s.loss || 0;

  let investSummary = null;
  if (isAdmin) {
    investSummary = { invest: 0, withdraw: 0 };
    for (const s of r.invSum) investSummary[s.entry_type] = s.total || 0;
  }

  let wallets = [];
  if (isStaff) {
    wallets = [{ user_id: u.id, name: u.name, ...(await walletOf(env, u.id)) }];
  } else {
    const staffUsers = r.users.filter((x) => x.role !== "admin" && x.status === "active");
    wallets = await Promise.all(staffUsers.map(async (x) => ({ user_id: x.id, name: x.name, ...(await walletOf(env, x.id)) })));
  }

  const cats = {};
  for (const t of Object.keys(CATEGORIES)) cats[t] = Object.keys(CATEGORIES[t]);

  return {
    me: userOut(u), units: r.units, users: r.users,
    transactions: [...r.pendTx, ...r.apprTx],
    mortality: [...r.pendMort, ...r.apprMort],
    transfers: r.transfers, investments: r.investments, invest_summary: investSummary,
    summary: { byUnit }, wallets, categories: cats,
    batches: r.batches, dues: r.dues, payments: r.payments, daily_logs: r.dailyLogs,
    reminders: r.reminders, closings: r.closings,
    server_date: new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10),
  };
}

// ---------- লেনদেন ----------
async function parseTx(env, user, b) {
  if (!isDate(b.date) || b.date > maxDate()) throw bad("তারিখ সঠিক নয়");
  const unitRow = await getUnit(env, user, b.unit);

  const type = String(b.type ?? "");
  const cats = Object.hasOwn(CATEGORIES, type) ? CATEGORIES[type] : null;
  if (!cats) throw bad("লেনদেনের ধরন সঠিক নয়");
  if (type === "capex" && user.role !== "admin") throw new HttpError(403, "অবকাঠামো এন্ট্রি শুধু মালিক দিতে পারবেন");
  const category = String(b.category ?? "");
  if (!Object.hasOwn(cats, category)) throw bad("খাত সঠিক নয়");

  const mode = String(b.unit_mode || "qty");
  if (!["qty", "weight", "dual", "lump"].includes(mode)) throw bad("হিসাবের একক সঠিক নয়");
  let qty = numIn(b.qty, "সংখ্যা");
  let weight = numIn(b.weight_kg, "ওজন");
  let rate = numIn(b.rate, "দর");
  if (mode === "qty") { weight = 0; if (qty <= 0) throw bad("সংখ্যা লিখুন"); }
  else if (mode === "weight") { qty = 0; if (weight <= 0) throw bad("ওজন লিখুন"); }
  else if (mode === "dual") { if (qty <= 0 || weight <= 0) throw bad("সংখ্যা ও ওজন দুটোই লিখুন"); }
  else { qty = 0; weight = 0; rate = 0; }

  const total = round2(numIn(b.total_amount, "মোট বিল"));
  if (total <= 0) throw bad("সঠিক টাকার পরিমাণ লিখুন");
  const paid = round2(numIn(b.paid_amount, "পরিশোধ"));
  if (paid > total) throw bad("পরিশোধ মোট বিলের বেশি হতে পারে না");
  const due = round2(total - paid);
  const party = text(b.party_name, 100, "ক্রেতা/দোকানের নাম");
  if (due > 0 && !party) throw bad("বাকি থাকলে ক্রেতা/দোকানের নাম লিখুন");
  const batchId = await checkBatch(env, b.batch_id, unitRow.unit_key);
  const effect = qty > 0 && (mode === "qty" || mode === "dual") ? cats[category] : "";
  if (effect && !Number.isInteger(qty)) throw bad("প্রাণীর সংখ্যা পূর্ণ সংখ্যা হতে হবে");
  return {
    date: b.date, unit: unitRow.unit_key, type, category, mode, qty, weight, rate, total, paid, due, party,
    note: text(b.note, 300, "নোট"), gps: text(b.gps_location, 60, "GPS"), photo: checkPhoto(b.photo_data),
    clientRef: b.client_ref ? text(b.client_ref, 64, "রেফারেন্স") : null, effect, batchId,
  };
}

const insertTxStmt = (env, user, p, st, corrects = null, reason = "") =>
  env.DB.prepare(
    `INSERT INTO transactions (date, unit, type, category, unit_mode, qty, weight_kg, rate, total_amount, paid_amount, paid_initial, due_amount,
      party_name, note, gps_location, photo_data, stock_effect, batch_id, corrects_id, correction_reason, client_ref, entered_by, verified_by, approved_by, status)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(p.date, p.unit, p.type, p.category, p.mode, p.qty, p.weight, p.rate, p.total, p.paid, p.paid, p.due, p.party, p.note, p.gps, p.photo,
    p.effect, p.batchId, corrects, reason, p.clientRef, user.id, st.verifiedBy, st.approvedBy, st.status);

async function createTransaction(env, ctx, request) {
  const { user } = ctx;
  const p = await parseTx(env, user, await readJson(request));
  if (p.clientRef) {
    const dup = await env.DB.prepare("SELECT id FROM transactions WHERE entered_by = ? AND client_ref = ?").bind(user.id, p.clientRef).first();
    if (dup) return { success: true, id: dup.id, duplicate: true };
  }
  const st = roleStatus(user);
  const applyNow = st.status === "approved" && p.effect;
  if (applyNow) await checkStock(env, p.unit, txDelta(p.effect, p.qty, 1));
  const stmts = [insertTxStmt(env, user, p, st)];
  if (applyNow) stmts.push(stockStmt(env, p.unit, txDelta(p.effect, p.qty, 1)));
  stmts.push(auditLastStmt(env, user.id, "CREATE", "transactions", `${p.category}: ${p.total} BDT`));
  const res = await env.DB.batch(stmts);
  return { success: true, id: res[0].meta.last_row_id, status: st.status };
}

// সংশোধন = পুরনো এন্ট্রি বাতিল (ইতিহাস থাকে) + কারণসহ নতুন এন্ট্রি; শুধু মালিক
async function correctTx(env, ctx, request) {
  requireRole(ctx, "admin");
  const { user } = ctx;
  const b = await readJson(request);
  const id = intId(b.id);
  const reason = text(b.reason, 200, "সংশোধনের কারণ", true);
  if (reason.length < 3) throw bad("সংশোধনের কারণ লিখুন");
  const old = await env.DB.prepare("SELECT id, unit, status, stock_effect, qty, category FROM transactions WHERE id = ?").bind(id).first();
  if (!old) throw new HttpError(404, "এন্ট্রি পাওয়া যায়নি");
  if (old.status === "void") throw new HttpError(409, "এন্ট্রি আগেই বাতিল হয়েছে");
  const pay = await env.DB.prepare("SELECT COUNT(*) AS c FROM due_payments WHERE tx_id = ? AND status != 'void'").bind(id).first();
  if (pay.c > 0) throw new HttpError(409, "এই এন্ট্রির বাকি আদায়/পরিশোধ রেকর্ড আছে, আগে সেগুলো বাতিল করুন");
  const p = await parseTx(env, user, { ...b, client_ref: null });
  const dOld = old.status === "approved" ? txDelta(old.stock_effect, old.qty, -1) : 0;
  const dNew = p.effect ? txDelta(p.effect, p.qty, 1) : 0;
  await checkStockMulti(env, [[old.unit, dOld], [p.unit, dNew]]);
  const stmts = [
    insertTxStmt(env, user, p, roleStatus(user), id, reason),
    auditLastStmt(env, user.id, "CORRECT_NEW", "transactions", `সংশোধন (#${id}): ${reason}`),
    env.DB.prepare("UPDATE transactions SET status = 'void' WHERE id = ?").bind(id),
    env.DB.prepare("UPDATE due_payments SET status = 'void' WHERE tx_id = ? AND status != 'void'").bind(id),
  ];
  if (dOld) stmts.push(stockStmt(env, old.unit, dOld));
  if (dNew) stmts.push(stockStmt(env, p.unit, dNew));
  stmts.push(auditStmt(env, user.id, "CORRECT_VOID", "transactions", id, `${old.category}: সংশোধনের কারণে বাতিল — ${reason}`));
  const res = await env.DB.batch(stmts);
  return { success: true, id: res[0].meta.last_row_id };
}

async function txStatus(env, ctx, request) {
  const { user } = ctx;
  const b = await readJson(request);
  const id = intId(b.id);
  const action = String(b.action ?? "");
  const tx = await env.DB.prepare("SELECT id, unit, status, stock_effect, qty, category, entered_by FROM transactions WHERE id = ?").bind(id).first();
  if (!tx) throw new HttpError(404, "এন্ট্রি পাওয়া যায়নি");

  const stmts = [];
  if (action === "verify") {
    requireRole(ctx, "manager", "admin");
    if (!(await canVerify(env, user, tx.entered_by))) throw new HttpError(403, "শুধু নিজের অধীন কর্মীর এন্ট্রি যাচাই করতে পারবেন");
    if (tx.status !== "pending_verify") throw new HttpError(409, "এই এন্ট্রি এখন যাচাইয়ের অবস্থায় নেই");
    stmts.push(env.DB.prepare("UPDATE transactions SET status = 'pending_approve', verified_by = ? WHERE id = ?").bind(user.id, id));
  } else if (action === "approve") {
    requireRole(ctx, "admin");
    if (!["pending_verify", "pending_approve"].includes(tx.status)) throw new HttpError(409, "এই এন্ট্রি অনুমোদনযোগ্য অবস্থায় নেই");
    const d = txDelta(tx.stock_effect, tx.qty, 1);
    if (d) await checkStock(env, tx.unit, d);
    stmts.push(env.DB.prepare("UPDATE transactions SET status = 'approved', approved_by = ?, verified_by = COALESCE(verified_by, ?) WHERE id = ?").bind(user.id, user.id, id));
    if (d) stmts.push(stockStmt(env, tx.unit, d));
  } else if (action === "void") {
    requireRole(ctx, "admin");
    if (tx.status === "void") throw new HttpError(409, "এন্ট্রি আগেই বাতিল হয়েছে");
    const pay = await env.DB.prepare("SELECT COUNT(*) AS c FROM due_payments WHERE tx_id = ? AND status = 'approved'").bind(id).first();
    if (pay.c > 0) throw new HttpError(409, "এই এন্ট্রির অনুমোদিত বাকি আদায়/পরিশোধ আছে, আগে সেগুলো বাতিল করুন");
    stmts.push(env.DB.prepare("UPDATE transactions SET status = 'void' WHERE id = ?").bind(id));
    stmts.push(env.DB.prepare("UPDATE due_payments SET status = 'void' WHERE tx_id = ? AND status != 'void'").bind(id));
    if (tx.status === "approved") {
      const d = txDelta(tx.stock_effect, tx.qty, -1);
      if (d) await checkStock(env, tx.unit, d);
      if (d) stmts.push(stockStmt(env, tx.unit, d));
    }
  } else {
    throw bad("অজানা কাজ");
  }
  stmts.push(auditStmt(env, user.id, action.toUpperCase(), "transactions", id, `${tx.category}: ${tx.status} → ${action}`));
  await env.DB.batch(stmts);
  return { success: true };
}

// ---------- বাকি আদায় / পরিশোধ ----------
async function createPayment(env, ctx, request) {
  const { user } = ctx;
  const b = await readJson(request);
  const txId = intId(b.tx_id, "এন্ট্রি");
  const tx = await env.DB.prepare("SELECT id, unit, type, status, due_amount, entered_by, party_name FROM transactions WHERE id = ?").bind(txId).first();
  if (!tx || tx.status !== "approved") throw bad("শুধু অনুমোদিত বাকি এন্ট্রিতে আদায়/পরিশোধ ধরা যায়");
  if (user.role === "staff" && tx.entered_by !== user.id) throw new HttpError(403, "অনুমতি নেই");
  assertUnitAccess(user, tx.unit);
  const amount = round2(numIn(b.amount, "টাকার পরিমাণ", { min: 0.01 }));
  const date = b.date ? b.date : new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10);
  if (!isDate(date) || date > maxDate()) throw bad("তারিখ সঠিক নয়");
  const note = text(b.note, 300, "নোট");
  const clientRef = b.client_ref ? text(b.client_ref, 64, "রেফারেন্স") : null;
  if (clientRef) {
    const dup = await env.DB.prepare("SELECT id FROM due_payments WHERE entered_by = ? AND client_ref = ?").bind(user.id, clientRef).first();
    if (dup) return { success: true, id: dup.id, duplicate: true };
  }
  const pend = await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM due_payments WHERE tx_id = ? AND status IN ('pending_verify','pending_approve')").bind(txId).first();
  if (amount + pend.s > tx.due_amount + 0.001) throw bad(`বাকি আছে ${tx.due_amount} ৳ (অপেক্ষমান আদায় ${pend.s} ৳ সহ এর বেশি দেওয়া যাবে না)`);
  const st = roleStatus(user);
  const stmts = [
    env.DB.prepare("INSERT INTO due_payments (tx_id, date, amount, note, client_ref, entered_by, verified_by, approved_by, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(txId, date, amount, note, clientRef, user.id, st.verifiedBy, st.approvedBy, st.status),
    auditLastStmt(env, user.id, "CREATE", "due_payments", `${tx.party_name}: ${amount} BDT (এন্ট্রি #${txId})`),
  ];
  if (st.status === "approved") {
    stmts.push(env.DB.prepare("UPDATE transactions SET paid_amount = ROUND(paid_amount + ?1, 2), due_amount = ROUND(due_amount - ?1, 2) WHERE id = ?2 AND status = 'approved'").bind(amount, txId));
  }
  const res = await env.DB.batch(stmts);
  return { success: true, id: res[0].meta.last_row_id, status: st.status };
}

async function paymentStatus(env, ctx, request) {
  const { user } = ctx;
  const b = await readJson(request);
  const id = intId(b.id);
  const action = String(b.action ?? "");
  const p = await env.DB.prepare(
    "SELECT p.id, p.tx_id, p.amount, p.status, p.entered_by, t.due_amount, t.status AS tx_status FROM due_payments p JOIN transactions t ON t.id = p.tx_id WHERE p.id = ?"
  ).bind(id).first();
  if (!p) throw new HttpError(404, "রেকর্ড পাওয়া যায়নি");
  const stmts = [];
  if (action === "verify") {
    requireRole(ctx, "manager", "admin");
    if (!(await canVerify(env, user, p.entered_by))) throw new HttpError(403, "শুধু নিজের অধীন কর্মীর এন্ট্রি যাচাই করতে পারবেন");
    if (p.status !== "pending_verify") throw new HttpError(409, "এখন যাচাইয়ের অবস্থায় নেই");
    stmts.push(env.DB.prepare("UPDATE due_payments SET status = 'pending_approve', verified_by = ? WHERE id = ?").bind(user.id, id));
  } else if (action === "approve") {
    requireRole(ctx, "admin");
    if (!["pending_verify", "pending_approve"].includes(p.status)) throw new HttpError(409, "অনুমোদনযোগ্য অবস্থায় নেই");
    if (p.tx_status !== "approved") throw new HttpError(409, "মূল এন্ট্রি বাতিল হয়েছে");
    if (p.amount > p.due_amount + 0.001) throw new HttpError(409, "বাকির চেয়ে বেশি টাকা ধরা যাবে না");
    stmts.push(env.DB.prepare("UPDATE due_payments SET status = 'approved', approved_by = ?, verified_by = COALESCE(verified_by, ?) WHERE id = ?").bind(user.id, user.id, id));
    stmts.push(env.DB.prepare("UPDATE transactions SET paid_amount = ROUND(paid_amount + ?1, 2), due_amount = ROUND(due_amount - ?1, 2) WHERE id = ?2").bind(p.amount, p.tx_id));
  } else if (action === "void") {
    requireRole(ctx, "admin");
    if (p.status === "void") throw new HttpError(409, "আগেই বাতিল হয়েছে");
    stmts.push(env.DB.prepare("UPDATE due_payments SET status = 'void' WHERE id = ?").bind(id));
    if (p.status === "approved" && p.tx_status === "approved") {
      stmts.push(env.DB.prepare("UPDATE transactions SET paid_amount = ROUND(paid_amount - ?1, 2), due_amount = ROUND(due_amount + ?1, 2) WHERE id = ?2").bind(p.amount, p.tx_id));
    }
  } else {
    throw bad("অজানা কাজ");
  }
  stmts.push(auditStmt(env, user.id, action.toUpperCase(), "due_payments", id, `${p.amount} BDT: ${p.status} → ${action}`));
  await env.DB.batch(stmts);
  return { success: true };
}

// ---------- মৃত্যু / জন্ম ----------
async function createMortality(env, ctx, request) {
  const { user } = ctx;
  const b = await readJson(request);
  if (!isDate(b.date) || b.date > maxDate()) throw bad("তারিখ সঠিক নয়");
  const unitRow = await getUnit(env, user, b.unit);
  const type = String(b.event_type ?? "");
  if (!["death", "birth"].includes(type)) throw bad("ধরন সঠিক নয়");
  const count = numIn(b.count, "সংখ্যা", { min: 1, max: 1e7 });
  if (!Number.isInteger(count)) throw bad("সংখ্যা পূর্ণ সংখ্যা হতে হবে");
  const loss = round2(numIn(b.estimated_loss, "আনুমানিক ক্ষতি"));
  const reason = text(b.reason, 300, "কারণ");
  const gps = text(b.gps_location, 60, "GPS");
  const photo = checkPhoto(b.photo_data);
  const batchId = await checkBatch(env, b.batch_id, unitRow.unit_key);
  const clientRef = b.client_ref ? text(b.client_ref, 64, "রেফারেন্স") : null;
  if (clientRef) {
    const dup = await env.DB.prepare("SELECT id FROM mortality_logs WHERE entered_by = ? AND client_ref = ?").bind(user.id, clientRef).first();
    if (dup) return { success: true, id: dup.id, duplicate: true };
  }
  const st = roleStatus(user);
  const stmts = [
    env.DB.prepare(
      `INSERT INTO mortality_logs (date, unit, event_type, count, estimated_loss, reason, gps_location, photo_data, batch_id, client_ref, entered_by, verified_by, approved_by, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(b.date, unitRow.unit_key, type, count, loss, reason, gps, photo, batchId, clientRef, user.id, st.verifiedBy, st.approvedBy, st.status),
  ];
  if (st.status === "approved") {
    const { s, d } = mortDelta(type, count, 1);
    await checkStock(env, unitRow.unit_key, s);
    stmts.push(stockStmt(env, unitRow.unit_key, s, d));
  }
  stmts.push(auditLastStmt(env, user.id, "CREATE", "mortality_logs", `${type} ${count} (${unitRow.unit_key})`));
  const res = await env.DB.batch(stmts);
  return { success: true, id: res[0].meta.last_row_id, status: st.status };
}

async function mortStatus(env, ctx, request) {
  const { user } = ctx;
  const b = await readJson(request);
  const id = intId(b.id);
  const action = String(b.action ?? "");
  const log = await env.DB.prepare("SELECT id, unit, event_type, count, status, entered_by FROM mortality_logs WHERE id = ?").bind(id).first();
  if (!log) throw new HttpError(404, "লগ পাওয়া যায়নি");

  const stmts = [];
  if (action === "verify") {
    requireRole(ctx, "manager", "admin");
    if (!(await canVerify(env, user, log.entered_by))) throw new HttpError(403, "শুধু নিজের অধীন কর্মীর এন্ট্রি যাচাই করতে পারবেন");
    if (log.status !== "pending_verify") throw new HttpError(409, "এই লগ এখন যাচাইয়ের অবস্থায় নেই");
    stmts.push(env.DB.prepare("UPDATE mortality_logs SET status = 'pending_approve', verified_by = ? WHERE id = ?").bind(user.id, id));
  } else if (action === "approve") {
    requireRole(ctx, "admin");
    if (!["pending_verify", "pending_approve"].includes(log.status)) throw new HttpError(409, "এই লগ অনুমোদনযোগ্য অবস্থায় নেই");
    const { s, d } = mortDelta(log.event_type, log.count, 1);
    await checkStock(env, log.unit, s);
    stmts.push(env.DB.prepare("UPDATE mortality_logs SET status = 'approved', approved_by = ?, verified_by = COALESCE(verified_by, ?) WHERE id = ?").bind(user.id, user.id, id));
    stmts.push(stockStmt(env, log.unit, s, d));
  } else if (action === "void") {
    requireRole(ctx, "admin");
    if (log.status === "void") throw new HttpError(409, "লগ আগেই বাতিল হয়েছে");
    stmts.push(env.DB.prepare("UPDATE mortality_logs SET status = 'void' WHERE id = ?").bind(id));
    if (log.status === "approved") {
      const { s, d } = mortDelta(log.event_type, log.count, -1);
      await checkStock(env, log.unit, s);
      stmts.push(stockStmt(env, log.unit, s, d));
    }
  } else {
    throw bad("অজানা কাজ");
  }
  stmts.push(auditStmt(env, user.id, action.toUpperCase(), "mortality_logs", id, `${log.event_type} ${log.count}: ${log.status} → ${action}`));
  await env.DB.batch(stmts);
  return { success: true };
}

// ---------- ছবি ----------
async function getPhoto(env, ctx, url) {
  const kind = url.searchParams.get("kind");
  const id = intId(url.searchParams.get("id"));
  const table = kind === "tx" ? "transactions" : kind === "mort" ? "mortality_logs" : null;
  if (!table) throw bad("ধরন সঠিক নয়");
  const row = await env.DB.prepare(`SELECT photo_data, entered_by FROM ${table} WHERE id = ?`).bind(id).first();
  if (!row || !row.photo_data) throw new HttpError(404, "ছবি নেই");
  if (ctx.user.role === "staff" && row.entered_by !== ctx.user.id) throw new HttpError(403, "অনুমতি নেই");
  return { photo: row.photo_data };
}

// ---------- ইনভেস্টমেন্ট ----------
async function createInvestment(env, ctx, request) {
  requireRole(ctx, "admin");
  const b = await readJson(request);
  const date = isDate(b.date) && b.date <= maxDate() ? b.date : null;
  if (!date) throw bad("তারিখ সঠিক নয়");
  const entryType = String(b.entry_type ?? "");
  if (!["invest", "withdraw"].includes(entryType)) throw bad("ধরন সঠিক নয়");
  const amount = round2(numIn(b.amount, "টাকার পরিমাণ", { min: 0.01 }));
  const name = text(b.investor_name, 80, "বিনিয়োগকারীর নাম", true);
  const purpose = text(b.purpose, 200, "উদ্দেশ্য");
  const note = text(b.note, 300, "নোট");
  await env.DB.batch([
    env.DB.prepare("INSERT INTO investments (date, unit, investor_name, entry_type, amount, purpose, note) VALUES (?, 'all', ?, ?, ?, ?, ?)").bind(date, name, entryType, amount, purpose, note),
    auditLastStmt(env, ctx.user.id, "CREATE", "investments", `${entryType}: ${amount} BDT`),
  ]);
  return { success: true };
}

// ---------- ক্যাশ ট্রান্সফার ----------
async function createTransfer(env, ctx, request) {
  const { user } = ctx;
  const b = await readJson(request);
  const toId = intId(b.to_user_id, "গ্রহীতা");
  if (toId === user.id) throw bad("নিজেকে টাকা দেওয়া যায় না");
  const target = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND status = 'active'").bind(toId).first();
  if (!target) throw bad("গ্রহীতা পাওয়া যায়নি");
  const amount = round2(numIn(b.amount, "টাকার পরিমাণ", { min: 0.01 }));
  const note = text(b.note, 300, "নোট");
  if (user.role !== "admin") {
    const w = await walletOf(env, user.id);
    if (amount > w.available) throw bad(`আপনার ক্যাশ ব্যালেন্স যথেষ্ট নয় (দেওয়া যাবে সর্বোচ্চ ${Math.max(0, w.available)} ৳)`);
  }
  const today = new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO cash_transfers (date, from_user_id, to_user_id, amount, note, confirmed) VALUES (?, ?, ?, ?, ?, 0)").bind(today, user.id, toId, amount, note),
    auditLastStmt(env, user.id, "CREATE", "cash_transfers", `→ #${toId}: ${amount} BDT`),
  ]);
  return { success: true };
}

async function confirmTransfer(env, ctx, request) {
  const b = await readJson(request);
  const id = intId(b.id);
  const tr = await env.DB.prepare("SELECT id, to_user_id, confirmed, amount FROM cash_transfers WHERE id = ?").bind(id).first();
  if (!tr) throw new HttpError(404, "হস্তান্তর পাওয়া যায়নি");
  if (tr.to_user_id !== ctx.user.id) throw new HttpError(403, "শুধু গ্রহীতা কনফার্ম করতে পারবেন");
  if (tr.confirmed === 1) throw new HttpError(409, "আগেই কনফার্ম হয়েছে");
  await env.DB.batch([
    env.DB.prepare("UPDATE cash_transfers SET confirmed = 1, confirmed_at = CURRENT_TIMESTAMP WHERE id = ? AND confirmed = 0").bind(id),
    auditStmt(env, ctx.user.id, "CONFIRM", "cash_transfers", id, `${tr.amount} BDT গৃহীত`),
  ]);
  return { success: true };
}

// ---------- কর্মী ব্যবস্থাপনা (শুধু মালিক) ----------
async function createUser(env, ctx, request) {
  requireRole(ctx, "admin");
  const b = await readJson(request);
  const name = text(b.name, 60, "নাম", true);
  if (name.length < 2) throw bad("নাম অনেক ছোট");
  const phone = String(b.phone ?? "").trim();
  if (!/^01\d{9}$/.test(phone)) throw bad("মোবাইল নম্বর ১১ সংখ্যার (01XXXXXXXXX) হতে হবে");
  const pin = checkNewPin(b.pin);
  const role = String(b.role ?? "");
  if (!["manager", "staff"].includes(role)) throw bad("পদবি সঠিক নয়");
  let assigned = String(b.assigned_unit ?? "all");
  if (assigned !== "all") {
    const un = await env.DB.prepare("SELECT unit_key FROM farm_units WHERE unit_key = ? AND active = 1").bind(assigned).first();
    if (!un) throw bad("নির্ধারিত সেকশন সঠিক নয়");
  }
  const bossId = b.reports_to ? intId(b.reports_to) : ctx.user.id;
  const boss = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND role IN ('admin','manager') AND status = 'active'").bind(bossId).first();
  if (!boss) throw bad("উর্ধ্বতন কর্মকর্তা সঠিক নয়");
  const exists = await env.DB.prepare("SELECT id FROM users WHERE phone = ?").bind(phone).first();
  if (exists) throw new HttpError(409, "এই মোবাইল নম্বর আগে থেকেই আছে");
  await env.DB.batch([
    env.DB.prepare("INSERT INTO users (name, phone, pin, pin_hash, must_change_pin, role, assigned_unit, reports_to) VALUES (?, ?, '', ?, 1, ?, ?, ?)").bind(name, phone, await hashPin(pin), role, assigned, bossId),
    auditLastStmt(env, ctx.user.id, "CREATE", "users", `${role}: ${name}`),
  ]);
  return { success: true };
}

async function setUserStatus(env, ctx, request) {
  requireRole(ctx, "admin");
  const b = await readJson(request);
  const id = intId(b.id);
  const status = String(b.status ?? "");
  if (!["active", "inactive"].includes(status)) throw bad("অবস্থা সঠিক নয়");
  const target = await env.DB.prepare("SELECT id, role FROM users WHERE id = ?").bind(id).first();
  if (!target) throw new HttpError(404, "কর্মী পাওয়া যায়নি");
  if (target.role === "admin") throw bad("মালিকের অ্যাকাউন্ট বন্ধ করা যায় না");
  const stmts = [env.DB.prepare("UPDATE users SET status = ? WHERE id = ?").bind(status, id)];
  if (status === "inactive") stmts.push(env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id));
  stmts.push(auditStmt(env, ctx.user.id, "SET_STATUS", "users", id, status));
  await env.DB.batch(stmts);
  return { success: true };
}

async function resetUserPin(env, ctx, request) {
  requireRole(ctx, "admin");
  const b = await readJson(request);
  const id = intId(b.id);
  const pin = checkNewPin(b.pin);
  const target = await env.DB.prepare("SELECT id, role FROM users WHERE id = ?").bind(id).first();
  if (!target) throw new HttpError(404, "কর্মী পাওয়া যায়নি");
  if (target.role === "admin") throw bad("নিজের পিন 'পিন পরিবর্তন' থেকে বদলান");
  await env.DB.batch([
    env.DB.prepare("UPDATE users SET pin_hash = ?, pin = '', must_change_pin = 1 WHERE id = ?").bind(await hashPin(pin), id),
    env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id),
    env.DB.prepare("DELETE FROM login_attempts WHERE phone = (SELECT phone FROM users WHERE id = ?)").bind(id),
    auditStmt(env, ctx.user.id, "RESET_PIN", "users", id, "পিন রিসেট"),
  ]);
  return { success: true };
}

// ---------- এক্সপোর্ট ----------
async function exportTx(env, ctx) {
  requireRole(ctx, "admin", "manager");
  const { results } = await env.DB.prepare(
    `SELECT t.date, t.unit, t.type, t.category, t.qty, t.weight_kg, t.rate, t.total_amount, t.paid_amount, t.due_amount, t.party_name, t.note,
            (SELECT name FROM users WHERE id = t.entered_by) AS entered_name
     FROM transactions t WHERE t.status = 'approved' ORDER BY t.date, t.id LIMIT 50000`
  ).all();
  return { rows: results };
}

// ---------- সেকশন (খামার/ঘের) ব্যবস্থাপনা ----------
async function createUnit(env, ctx, request) {
  requireRole(ctx, "admin");
  const b = await readJson(request);
  const name = text(b.name, 60, "সেকশনের নাম", true);
  const kind = String(b.kind ?? "other");
  if (!UNIT_KINDS.includes(kind)) throw bad("ধরন সঠিক নয়");
  const stock = numIn(b.initial_stock, "শুরুর স্টক", { max: 1e8 });
  if (!Number.isInteger(stock)) throw bad("শুরুর স্টক পূর্ণ সংখ্যা হতে হবে");
  let n = (await env.DB.prepare("SELECT COUNT(*) AS c FROM farm_units WHERE kind = ?").bind(kind).first()).c + 1;
  let key = `${kind}${n}`;
  while (await env.DB.prepare("SELECT 1 FROM farm_units WHERE unit_key = ?").bind(key).first()) key = `${kind}${++n}`;
  await env.DB.batch([
    env.DB.prepare("INSERT INTO farm_units (unit_key, unit_name, kind, current_stock) VALUES (?, ?, ?, ?)").bind(key, name, kind, stock),
    auditLastStmt(env, ctx.user.id, "CREATE", "farm_units", `${name} (${key})`),
  ]);
  return { success: true, unit_key: key };
}

async function setUnitActive(env, ctx, request) {
  requireRole(ctx, "admin");
  const b = await readJson(request);
  const row = await env.DB.prepare("SELECT unit_key FROM farm_units WHERE unit_key = ?").bind(String(b.unit_key ?? "")).first();
  if (!row) throw new HttpError(404, "সেকশন পাওয়া যায়নি");
  const active = b.active ? 1 : 0;
  await env.DB.batch([
    env.DB.prepare("UPDATE farm_units SET active = ? WHERE unit_key = ?").bind(active, row.unit_key),
    auditStmt(env, ctx.user.id, active ? "ACTIVATE" : "DEACTIVATE", "farm_units", null, row.unit_key),
  ]);
  return { success: true };
}

// ---------- ব্যাচ / মৌসুম ----------
async function createBatch(env, ctx, request) {
  requireRole(ctx, "admin", "manager");
  const b = await readJson(request);
  const unitRow = await getUnit(env, ctx.user, b.unit);
  const name = text(b.name, 80, "ব্যাচের নাম", true);
  const start = isDate(b.start_date) && b.start_date <= maxDate() ? b.start_date : null;
  if (!start) throw bad("শুরুর তারিখ সঠিক নয়");
  const qty = numIn(b.initial_qty, "শুরুর সংখ্যা", { max: 1e8 });
  if (!Number.isInteger(qty)) throw bad("শুরুর সংখ্যা পূর্ণ সংখ্যা হতে হবে");
  const note = text(b.note, 300, "নোট");
  await env.DB.batch([
    env.DB.prepare("INSERT INTO batches (unit, name, start_date, initial_qty, note, created_by) VALUES (?, ?, ?, ?, ?, ?)").bind(unitRow.unit_key, name, start, qty, note, ctx.user.id),
    auditLastStmt(env, ctx.user.id, "CREATE", "batches", `${name} (${unitRow.unit_key})`),
  ]);
  return { success: true };
}

async function closeBatch(env, ctx, request) {
  requireRole(ctx, "admin");
  const b = await readJson(request);
  const id = intId(b.id);
  const row = await env.DB.prepare("SELECT id, status, name FROM batches WHERE id = ?").bind(id).first();
  if (!row) throw new HttpError(404, "ব্যাচ পাওয়া যায়নি");
  if (row.status === "closed") throw new HttpError(409, "ব্যাচ আগেই বন্ধ");
  const today = new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10);
  await env.DB.batch([
    env.DB.prepare("UPDATE batches SET status = 'closed', end_date = ? WHERE id = ?").bind(today, id),
    auditStmt(env, ctx.user.id, "CLOSE", "batches", id, row.name),
  ]);
  return { success: true };
}

// ---------- দৈনিক লগ ----------
async function createDailyLog(env, ctx, request) {
  const { user } = ctx;
  const b = await readJson(request);
  if (!isDate(b.date) || b.date > maxDate()) throw bad("তারিখ সঠিক নয়");
  const unitRow = await getUnit(env, user, b.unit);
  const type = String(b.log_type ?? "");
  if (!LOG_TYPES.includes(type)) throw bad("লগের ধরন সঠিক নয়");
  const value = round2(numIn(b.value, "পরিমাণ", { max: 1e9 }));
  const note = text(b.note, 300, "নোট");
  if (type === "note" && !note) throw bad("নোট লিখুন");
  if (type !== "note" && value <= 0) throw bad("পরিমাণ লিখুন");
  const batchId = await checkBatch(env, b.batch_id, unitRow.unit_key);
  const clientRef = b.client_ref ? text(b.client_ref, 64, "রেফারেন্স") : null;
  if (clientRef) {
    const dup = await env.DB.prepare("SELECT id FROM daily_logs WHERE entered_by = ? AND client_ref = ?").bind(user.id, clientRef).first();
    if (dup) return { success: true, id: dup.id, duplicate: true };
  }
  const res = await env.DB.batch([
    env.DB.prepare("INSERT INTO daily_logs (date, unit, batch_id, log_type, value, note, client_ref, entered_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").bind(b.date, unitRow.unit_key, batchId, type, value, note, clientRef, user.id),
    auditLastStmt(env, user.id, "CREATE", "daily_logs", `${type} ${value} (${unitRow.unit_key})`),
  ]);
  return { success: true, id: res[0].meta.last_row_id };
}

// ---------- রিমাইন্ডার ----------
async function createReminder(env, ctx, request) {
  requireRole(ctx, "admin", "manager");
  const b = await readJson(request);
  const title = text(b.title, 120, "কাজের বিবরণ", true);
  if (!isDate(b.due_date)) throw bad("তারিখ সঠিক নয়");
  let unit = String(b.unit ?? "all");
  if (unit !== "all") unit = (await getUnit(env, ctx.user, unit)).unit_key;
  await env.DB.batch([
    env.DB.prepare("INSERT INTO reminders (title, unit, due_date, created_by) VALUES (?, ?, ?, ?)").bind(title, unit, b.due_date, ctx.user.id),
    auditLastStmt(env, ctx.user.id, "CREATE", "reminders", title),
  ]);
  return { success: true };
}

async function doneReminder(env, ctx, request) {
  const b = await readJson(request);
  const id = intId(b.id);
  const r = await env.DB.prepare("SELECT id, status, unit, title FROM reminders WHERE id = ?").bind(id).first();
  if (!r) throw new HttpError(404, "পাওয়া যায়নি");
  if (r.status === "done") throw new HttpError(409, "আগেই সম্পন্ন");
  if (r.unit !== "all") assertUnitAccess(ctx.user, r.unit);
  await env.DB.batch([
    env.DB.prepare("UPDATE reminders SET status = 'done', done_by = ?, done_at = CURRENT_TIMESTAMP WHERE id = ?").bind(ctx.user.id, id),
    auditStmt(env, ctx.user.id, "DONE", "reminders", id, r.title),
  ]);
  return { success: true };
}

// ---------- দিন শেষে ক্যাশ মিলানো ----------
async function cashClosing(env, ctx, request) {
  const { user } = ctx;
  if (user.role === "admin") throw bad("ক্যাশ মিলানো কর্মীদের জন্য");
  const b = await readJson(request);
  const counted = round2(numIn(b.counted, "গণনা করা নগদ", { max: 1e9 }));
  const note = text(b.note, 300, "নোট");
  const w = await walletOf(env, user.id);
  const expected = round2(w.balance);
  const diff = round2(counted - expected);
  if (diff !== 0 && !note) throw bad("হিসাবে গরমিল আছে, কারণ নোটে লিখুন");
  const today = new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO cash_closings (date, user_id, expected, counted, diff, note) VALUES (?, ?, ?, ?, ?, ?)").bind(today, user.id, expected, counted, diff, note),
    auditLastStmt(env, user.id, "CASH_CLOSE", "cash_closings", `হিসাব ${expected} / গণনা ${counted} / পার্থক্য ${diff}`),
  ]);
  return { success: true, expected, diff };
}

// ---------- রিপোর্ট ----------
async function report(env, ctx, url) {
  const { user } = ctx;
  const today = new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10);
  const from = url.searchParams.get("from") || today.slice(0, 8) + "01";
  const to = url.searchParams.get("to") || today;
  if (!isDate(from) || !isDate(to) || from > to) throw bad("তারিখের সীমা সঠিক নয়");
  const unit = url.searchParams.get("unit") || "";
  const batch = url.searchParams.get("batch") || "";
  let where = "status = 'approved' AND date BETWEEN ? AND ?";
  const args = [from, to];
  if (unit) { where += " AND unit = ?"; args.push(unit); }
  if (batch) { where += " AND batch_id = ?"; args.push(intId(batch, "ব্যাচ")); }
  if (user.role === "staff") { where += " AND entered_by = ?"; args.push(user.id); }
  const [tx, mort] = await env.DB.batch([
    env.DB.prepare(
      `SELECT unit, batch_id, type, category, substr(date, 1, 7) AS ym, COUNT(*) AS n, SUM(total_amount) AS total, SUM(paid_amount) AS paid, SUM(due_amount) AS due
       FROM transactions WHERE ${where} GROUP BY unit, batch_id, type, category, ym`
    ).bind(...args),
    env.DB.prepare(
      `SELECT unit, batch_id, event_type, substr(date, 1, 7) AS ym, SUM(count) AS cnt, SUM(estimated_loss) AS loss
       FROM mortality_logs WHERE ${where} GROUP BY unit, batch_id, event_type, ym`
    ).bind(...args),
  ]);
  return { from, to, rows: tx.results, mort: mort.results };
}

// ---------- অডিট ও ব্যাকআপ (মালিক) ----------
async function auditList(env, ctx) {
  requireRole(ctx, "admin");
  const { results } = await env.DB.prepare(
    `SELECT a.id, a.action, a.target_table, a.target_id, a.details, a.created_at, (SELECT name FROM users WHERE id = a.user_id) AS user_name
     FROM audit_logs a ORDER BY a.id DESC LIMIT 300`
  ).all();
  return { logs: results };
}

async function backup(env, ctx) {
  requireRole(ctx, "admin");
  const q = async (sql) => (await env.DB.prepare(sql).all()).results;
  const data = {
    exported_at: new Date().toISOString(),
    note: "ছবি, পিন ও সেশন এই ব্যাকআপে নেই",
    users: await q("SELECT id, name, phone, role, assigned_unit, reports_to, status, created_at FROM users"),
    farm_units: await q("SELECT * FROM farm_units"),
    batches: await q("SELECT * FROM batches"),
    transactions: await q("SELECT id, date, unit, type, category, unit_mode, qty, weight_kg, rate, total_amount, paid_amount, paid_initial, due_amount, party_name, note, stock_effect, batch_id, corrects_id, correction_reason, entered_by, verified_by, approved_by, status, created_at FROM transactions"),
    due_payments: await q("SELECT * FROM due_payments"),
    mortality_logs: await q("SELECT id, date, unit, event_type, count, estimated_loss, reason, batch_id, entered_by, verified_by, approved_by, status, created_at FROM mortality_logs"),
    investments: await q("SELECT * FROM investments"),
    cash_transfers: await q("SELECT * FROM cash_transfers"),
    cash_closings: await q("SELECT * FROM cash_closings"),
    daily_logs: await q("SELECT * FROM daily_logs"),
    reminders: await q("SELECT * FROM reminders"),
    audit_logs: await q("SELECT * FROM audit_logs"),
  };
  return data;
}

// ---------- রাউটার ----------
async function handleApi(env, request, url) {
  const route = `${request.method} ${url.pathname}`;
  if (route === "POST /api/login") return login(env, request);

  const ctx = await authenticate(request, env);
  const open = ["GET /api/me", "POST /api/change-pin", "POST /api/logout"];
  if (ctx.user.must_change_pin === 1 && !open.includes(route)) {
    throw new HttpError(403, "আগে নতুন পিন দিন", "PIN_CHANGE_REQUIRED");
  }

  switch (route) {
    case "GET /api/me": return { user: userOut(ctx.user) };
    case "POST /api/logout":
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(ctx.tokenHash).run();
      return { success: true };
    case "POST /api/change-pin": return changePin(env, ctx, request);
    case "GET /api/bootstrap": return bootstrap(env, ctx);
    case "GET /api/photo": return getPhoto(env, ctx, url);
    case "GET /api/export": return exportTx(env, ctx);
    case "GET /api/report": return report(env, ctx, url);
    case "GET /api/audit": return auditList(env, ctx);
    case "GET /api/backup": return backup(env, ctx);
    case "POST /api/transactions/correct": return correctTx(env, ctx, request);
    case "POST /api/payments": return createPayment(env, ctx, request);
    case "POST /api/payments/status": return paymentStatus(env, ctx, request);
    case "POST /api/units": return createUnit(env, ctx, request);
    case "POST /api/units/status": return setUnitActive(env, ctx, request);
    case "POST /api/batches": return createBatch(env, ctx, request);
    case "POST /api/batches/close": return closeBatch(env, ctx, request);
    case "POST /api/daily-logs": return createDailyLog(env, ctx, request);
    case "POST /api/reminders": return createReminder(env, ctx, request);
    case "POST /api/reminders/done": return doneReminder(env, ctx, request);
    case "POST /api/cash-closing": return cashClosing(env, ctx, request);
    case "POST /api/transactions": return createTransaction(env, ctx, request);
    case "POST /api/transactions/status": return txStatus(env, ctx, request);
    case "POST /api/mortality": return createMortality(env, ctx, request);
    case "POST /api/mortality/status": return mortStatus(env, ctx, request);
    case "POST /api/investments": return createInvestment(env, ctx, request);
    case "POST /api/transfers": return createTransfer(env, ctx, request);
    case "POST /api/transfers/confirm": return confirmTransfer(env, ctx, request);
    case "POST /api/users": return createUser(env, ctx, request);
    case "POST /api/users/status": return setUserStatus(env, ctx, request);
    case "POST /api/users/reset-pin": return resetUserPin(env, ctx, request);
    default: throw new HttpError(404, "পাওয়া যায়নি");
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS ? env.ASSETS.fetch(request) : new Response("Farm & Gher Hisab API Running", { status: 200 });
    }
    try {
      return json(await handleApi(env, request, url));
    } catch (err) {
      if (err instanceof HttpError) return json({ error: err.message, code: err.code }, err.status);
      console.error("API error:", err && err.stack ? err.stack : err);
      return json({ error: "সার্ভারে সমস্যা হয়েছে, আবার চেষ্টা করুন" }, 500);
    }
  },
};
