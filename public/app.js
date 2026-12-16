'use strict';

// ====== অবস্থা ======
let token = '';
try { token = localStorage.getItem('farm_token') || ''; } catch (e) { token = ''; }
let currentUser = null;
let appData = null;
let unitFilter = 'all';
let unitMode = 'qty';
let photos = { tx: '', mort: '' };
let gps = 'GPS অনুপলব্ধ';
let txRef = newRef();
let mortRef = newRef();
let busy = false;
let pinForced = false;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = (n) => Number(n || 0).toLocaleString('en-IN', { maximumFractionDigits: 2 });
const pad = (n) => String(n).padStart(2, '0');
const todayStr = () => { const d = new Date(); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; }; // ডিভাইসের স্থানীয় তারিখ
function newRef() {
  try { return crypto.randomUUID(); } catch (e) { return 'r' + Date.now() + Math.random().toString(36).slice(2); }
}

const STATUS_LABEL = { pending_verify: 'যাচাইয়ের অপেক্ষায়', pending_approve: 'অনুমোদনের অপেক্ষায়', approved: 'অনুমোদিত', void: 'বাতিল' };
const ROLE_LABEL = { admin: '👑 মালিক', manager: '👔 প্রধান কর্মী', staff: '👷 কর্মী' };
const TYPE_LABEL = { income: 'আয়', expense: 'খরচ', capex: 'অবকাঠামো', };
const TYPE_OPTION = { expense: '🔴 দৈনিক খরচ (Expense)', income: '🟢 বিক্রি / আয় (Income)', capex: '🏗️ অবকাঠামো / সেটআপ (CapEx)' };

// ====== সহায়ক ======
function toast(msg, isErr) {
  const t = document.createElement('div');
  t.className = 'toast' + (isErr ? ' err' : '');
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), isErr ? 4500 : 2500);
}

function clearSession() {
  token = '';
  currentUser = null;
  appData = null;
  try { localStorage.removeItem('farm_token'); } catch (e) { /* ignore */ }
  cacheClear();
}

async function api(path, opts = {}) {
  const { method = 'GET', body } = opts;
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers['Authorization'] = 'Bearer ' + token;
  let res;
  try {
    res = await fetch(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch (e) {
    // অফলাইনে নতুন এন্ট্রি ফোনে জমা রাখা (client_ref থাকায় পরে ডুপ্লিকেট হবে না)
    if (method === 'POST' && QUEUEABLE.includes(path) && body && body.client_ref && currentUser) {
      try {
        await qPut({ ref: body.client_ref, path, body, user_id: currentUser.id, created: Date.now() });
        offlineMode = true;
        updateNetBanner();
        return { success: true, queued: true, status: 'pending_verify' };
      } catch (e2) { /* সংরক্ষণ ব্যর্থ — নিচে ত্রুটি */ }
    }
    const err = new Error('ইন্টারনেট সংযোগ নেই, আবার চেষ্টা করুন');
    err.offline = true;
    throw err;
  }
  offlineMode = false;
  let data = null;
  try { data = await res.json(); } catch (e) { /* ignore */ }
  if (!res.ok) {
    if (res.status === 401 && path !== '/api/login') {
      clearSession();
      showLogin();
      throw new Error((data && data.error) || 'সেশন শেষ, আবার লগইন করুন');
    }
    if (res.status === 403 && data && data.code === 'PIN_CHANGE_REQUIRED') openPinModal(true);
    throw new Error((data && data.error) || 'ত্রুটি হয়েছে');
  }
  return data;
}

// বাটন চাপার সময় ডবল সাবমিট আটকায়
async function guarded(btn, fn) {
  if (busy) return;
  busy = true;
  if (btn) btn.disabled = true;
  try { await fn(); } catch (e) { toast(e.message, true); } finally { busy = false; if (btn) btn.disabled = false; }
}

// ====== লগইন / লগআউট ======
function showLogin() {
  $('appScreen').classList.add('hidden');
  $('pinModal').classList.add('hidden');
  $('loginScreen').classList.remove('hidden');
  $('loginPin').value = '';
}

async function doLogin() {
  $('loginErr').textContent = '';
  const phone = $('loginPhone').value.trim();
  const pin = $('loginPin').value.trim();
  if (!phone || !pin) { $('loginErr').textContent = 'মোবাইল নম্বর ও পিন দিন'; return; }
  await guarded($('loginBtn'), async () => {
    try {
      const data = await api('/api/login', { method: 'POST', body: { phone, pin } });
      token = data.token;
      try { localStorage.setItem('farm_token', token); } catch (e) { /* ignore */ }
      currentUser = data.user;
      $('loginPin').value = '';
      enterApp();
    } catch (e) {
      $('loginErr').textContent = e.message;
    }
  });
}

async function logout() {
  const pend = currentUser ? (await qAll()).filter((x) => x.user_id === currentUser.id).length : 0;
  if (pend && !confirm(`${pend} টি এন্ট্রি এখনও পাঠানো হয়নি। লগআউট করলে সেগুলো ফোনে থেকে যাবে, তবে আবার এই একাউন্টে লগইন করে ইন্টারনেটে এলে যাবে। লগআউট করবেন?`)) return;
  try { await api('/api/logout', { method: 'POST', body: {} }); } catch (e) { /* ignore */ }
  clearSession();
  location.reload();
}

function enterApp() {
  $('loginScreen').classList.add('hidden');
  $('appScreen').classList.remove('hidden');
  applyRoleUI();
  if (currentUser.must_change_pin) openPinModal(true);
  else loadData();
}

function applyRoleUI() {
  const who = `${currentUser.name} (${ROLE_LABEL[currentUser.role] || ''})`;
  $('userBadge').textContent = who;
  $('sideUser').textContent = who;
  document.querySelectorAll('.admin-only').forEach((el) => el.classList.toggle('hidden', currentUser.role !== 'admin'));
  $('exportBtn').classList.toggle('hidden', currentUser.role === 'staff');
}

// ====== ডেটা লোড ======
async function loadData() {
  try {
    appData = await api('/api/bootstrap');
    currentUser = appData.me;
    offlineMode = false;
    applyRoleUI();
    buildTypeOptions();
    renderAll();
    cacheSave();
    updateNetBanner();
    flushQueue();
  } catch (e) {
    if (e.offline && token) {
      offlineMode = true;
      if (!appData) {
        const c = await cacheLoad();
        if (c && c.user_id === (currentUser && currentUser.id)) { appData = c.data; buildTypeOptions(); renderAll(); }
      }
      updateNetBanner();
      toast('ইন্টারনেট নেই — অফলাইন মোডে আছেন', true);
    } else if (token) toast(e.message, true);
  }
}

function switchTab(name) {
  document.querySelectorAll('#tabBar .nav-item').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
  closeSidebar();
  window.scrollTo(0, 0);
  ['dashboard', 'entry', 'mortality', 'daily', 'dues', 'stock', 'wallet', 'reports', 'batches', 'animals', 'health', 'invest', 'staff', 'workers', 'partners', 'audit'].forEach((t) => $('tab-' + t).classList.add('hidden'));
  $('tab-' + name).classList.remove('hidden');
  if (name === 'workers') loadWorkers();
  if (name === 'partners') loadPartners();
  if (name === 'audit') loadCloudBackups();
}

function openSidebar() {
  $('sidebar').classList.add('open');
  $('sideBackdrop').classList.remove('hidden');
}
function closeSidebar() {
  $('sidebar').classList.remove('open');
  $('sideBackdrop').classList.add('hidden');
}

function setUnitFilter(unit) {
  unitFilter = unit;
  document.querySelectorAll('#unitFilterBar .nav-item').forEach((p) => p.classList.toggle('active', p.dataset.unit === unit));
  if (appData) { renderDashboard(); renderDues(); renderHealth(); }
  switchTab('dashboard');
}

// ====== নতুন হিসাব ফর্ম ======
function buildTypeOptions() {
  if (!appData || $('txType').options.length) return;
  const types = currentUser.role === 'admin' ? ['expense', 'income', 'capex'] : ['expense', 'income'];
  $('txType').innerHTML = types.map((t) => `<option value="${t}">${esc(TYPE_OPTION[t])}</option>`).join('');
  updateCategoryOptions();
}

function updateCategoryOptions() {
  const type = $('txType').value;
  const cats = (appData && appData.categories && appData.categories[type]) || [];
  $('txCategory').innerHTML = cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join('');
  autoSelectUnitMode();
}

function autoSelectUnitMode() {
  const cat = $('txCategory').value;
  let mode = 'qty';
  if (cat.includes('মুরগি বিক্রি') || cat.includes('ছাগল বিক্রি') || cat.includes('হাঁস বিক্রি')) mode = 'dual';
  else if (cat.includes('মাছ বিক্রি') || cat.includes('ফিড') || cat.includes('চুন')) mode = 'weight';
  else if (cat.includes('লিজ') || cat.includes('নির্মাণ') || cat.includes('বেতন') || cat.includes('বিদ্যুৎ')) mode = 'lump';
  setUnitMode(mode);
}

function setUnitMode(mode) {
  unitMode = mode;
  document.querySelectorAll('#unitModePills .pill').forEach((p) => p.classList.toggle('active', p.dataset.mode === mode));
  $('qtyField').classList.toggle('hidden', mode === 'weight' || mode === 'lump');
  $('weightField').classList.toggle('hidden', mode === 'qty' || mode === 'lump');
  $('rateField').classList.toggle('hidden', mode === 'lump');
  $('rateLabel').textContent = mode === 'weight' || mode === 'dual' ? 'দর (প্রতি কেজি)' : 'দর (প্রতিটির)';
  recalcTx();
}

function convertMaund() {
  const m = prompt('কত মণ? (১ মণ = ৪০ কেজি ধরা হয়েছে)');
  if (m && !isNaN(m) && parseFloat(m) > 0) {
    $('txWeight').value = (parseFloat(m) * 40).toFixed(2);
    recalcTx();
  }
}

function recalcTx() {
  const qty = parseFloat($('txQty').value) || 0;
  const weight = parseFloat($('txWeight').value) || 0;
  const rate = parseFloat($('txRate').value) || 0;
  let total = 0;
  let info = '';
  if (unitMode === 'qty') {
    total = qty * rate;
    info = `${fmt(qty)} টি × ${fmt(rate)} ৳ = ${fmt(total)} ৳`;
  } else if (unitMode === 'weight') {
    total = weight * rate;
    info = `${fmt(weight)} কেজি × ${fmt(rate)} ৳ = ${fmt(total)} ৳`;
  } else if (unitMode === 'dual') {
    total = weight * rate;
    const avg = qty > 0 ? (weight / qty).toFixed(2) : 0;
    info = `${fmt(qty)} টি (মোট ${fmt(weight)} কেজি, গড় ${avg} কেজি/টি) × ${fmt(rate)} ৳ = ${fmt(total)} ৳`;
  } else {
    info = 'থোক টাকার পরিমাণ নিচে লিখুন';
  }
  $('txCalcPreview').textContent = 'মোট হিসাব: ' + info;
  if (unitMode !== 'lump' && total > 0) {
    $('txTotal').value = Math.round(total);
    $('txPaid').value = Math.round(total);
  }
  recalcDue();
}

function recalcDue() {
  const total = parseFloat($('txTotal').value) || 0;
  const paid = parseFloat($('txPaid').value) || 0;
  $('txDue').value = Math.max(0, total - paid);
}

// ====== ছবি ======
function handleImageUpload(input, key, previewId) {
  const file = input.files[0];
  if (!file) return;
  if (!photoIsFresh(file)) {
    input.value = '';
    toast('গ্যালারির পুরনো ছবি নেওয়া যাবে না — এখনই ক্যামেরা দিয়ে ছবি তুলুন', true);
    return;
  }
  const reader = new FileReader();
  reader.onload = (e) => {
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      const scale = Math.min(1, 700 / img.width);
      canvas.width = Math.round(img.width * scale);
      canvas.height = Math.round(img.height * scale);
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      ctx.fillStyle = 'rgba(0,0,0,0.65)';
      ctx.fillRect(0, canvas.height - 36, canvas.width, 36);
      ctx.fillStyle = '#fff';
      ctx.font = '12px sans-serif';
      ctx.fillText(`${new Date().toLocaleString('bn-BD')} | ${currentUser.name} | ${gps}`, 8, canvas.height - 14);
      const dataUrl = canvas.toDataURL('image/jpeg', 0.6);
      photos[key] = dataUrl;
      const prev = $(previewId);
      prev.src = dataUrl;
      prev.classList.remove('hidden');
    };
    img.onerror = () => toast('ছবিটি পড়া যায়নি', true);
    img.src = e.target.result;
  };
  reader.readAsDataURL(file);
}

async function viewPhoto(kind, id) {
  try {
    const r = await api(`/api/photo?kind=${encodeURIComponent(kind)}&id=${encodeURIComponent(id)}`);
    $('photoModalImg').src = r.photo;
    $('photoModal').classList.remove('hidden');
  } catch (e) { toast(e.message, true); }
}

// ====== সাবমিট ======
async function submitTransaction() {
  const total_amount = parseFloat($('txTotal').value) || 0;
  if (total_amount <= 0) return toast('সঠিক টাকার পরিমাণ লিখুন', true);
  const paid = parseFloat($('txPaid').value) || 0;
  if (paid > total_amount) return toast('পরিশোধ মোট বিলের বেশি হতে পারে না', true);
  if (total_amount - paid > 0 && !$('txParty').value.trim()) return toast('বাকি থাকলে ক্রেতা/দোকানের নাম লিখুন', true);

  await guarded($('submitTxBtn'), async () => {
    if (corrId && !$('corrReason').value.trim()) throw new Error('সংশোধনের কারণ লিখুন');
    const r = await api(corrId ? '/api/transactions/correct' : '/api/transactions', {
      method: 'POST',
      body: {
        ...(corrId ? { id: corrId, reason: $('corrReason').value.trim() } : {}),
        batch_id: parseInt($('txBatch').value, 10) || undefined,
        date: $('txDate').value,
        unit: $('txUnit').value,
        type: $('txType').value,
        category: $('txCategory').value,
        unit_mode: unitMode,
        qty: parseFloat($('txQty').value) || 0,
        weight_kg: parseFloat($('txWeight').value) || 0,
        rate: parseFloat($('txRate').value) || 0,
        total_amount,
        paid_amount: paid,
        party_name: $('txParty').value,
        note: $('txNote').value,
        gps_location: gps,
        photo_data: photos.tx,
        client_ref: txRef,
      },
    });
    toast(r.queued ? 'ইন্টারনেট নেই — ফোনে জমা হয়েছে, নেট পেলে নিজে থেকে যাবে' : corrId ? 'সংশোধন সম্পন্ন হয়েছে' : r.status === 'approved' ? 'হিসাব সংরক্ষিত ও অনুমোদিত হয়েছে' : 'হিসাব সংরক্ষিত হয়েছে, যাচাইয়ের অপেক্ষায়');
    if (corrId) cancelCorrection();
    ['txQty', 'txWeight', 'txRate', 'txTotal', 'txPaid', 'txParty', 'txNote'].forEach((id) => { $(id).value = ''; });
    $('txDue').value = '0';
    $('txPhoto').value = '';
    photos.tx = '';
    $('txPhotoPreview').classList.add('hidden');
    txRef = newRef();
    recalcTx();
    await loadData();
    switchTab('dashboard');
  });
}

async function submitMortality() {
  const count = parseInt($('mortCount').value, 10) || 0;
  if (count <= 0) return toast('সংখ্যা লিখুন', true);
  await guarded($('submitMortBtn'), async () => {
    const mr = await api('/api/mortality', {
      method: 'POST',
      body: {
        date: $('mortDate').value,
        unit: $('mortUnit').value,
        event_type: $('mortType').value,
        count,
        batch_id: parseInt($('mortBatch').value, 10) || undefined,
        estimated_loss: parseFloat($('mortLoss').value) || 0,
        reason: $('mortReason').value,
        gps_location: gps,
        photo_data: photos.mort,
        client_ref: mortRef,
      },
    });
    toast(mr.queued ? 'ইন্টারনেট নেই — ফোনে জমা হয়েছে, নেট পেলে নিজে থেকে যাবে' : 'স্টক লগ সংরক্ষিত হয়েছে');
    ['mortCount', 'mortLoss', 'mortReason'].forEach((id) => { $(id).value = ''; });
    $('mortPhoto').value = '';
    photos.mort = '';
    $('mortPhotoPreview').classList.add('hidden');
    mortRef = newRef();
    await loadData();
  });
}

async function statusAction(kind, id, action) {
  if (action === 'void' && !confirm('এই এন্ট্রি বাতিল করবেন? অনুমোদিত হলে স্টকও আগের অবস্থায় ফিরবে।')) return;
  await guarded(null, async () => {
    await api(kind === 'tx' ? '/api/transactions/status' : '/api/mortality/status', { method: 'POST', body: { id: Number(id), action } });
    await loadData();
  });
}

async function submitInvestment() {
  const amount = parseFloat($('invAmount').value) || 0;
  if (amount <= 0) return toast('টাকার পরিমাণ দিন', true);
  await guarded($('submitInvBtn'), async () => {
    await api('/api/investments', {
      method: 'POST',
      body: { date: todayStr(), investor_name: $('invName').value, entry_type: $('invType').value, amount, purpose: $('invPurpose').value },
    });
    toast('ইনভেস্টমেন্ট এন্ট্রি সম্পন্ন');
    $('invAmount').value = '';
    await loadData();
  });
}

async function submitTransfer() {
  const to_user_id = parseInt($('transferTo').value, 10);
  const amount = parseFloat($('transferAmount').value) || 0;
  if (!to_user_id || amount <= 0) return toast('সঠিক তথ্য দিন', true);
  await guarded($('submitTransferBtn'), async () => {
    await api('/api/transfers', { method: 'POST', body: { to_user_id, amount, note: $('transferNote').value } });
    toast('হস্তান্তর এন্ট্রি হয়েছে। গ্রহীতা কনফার্ম করলে ব্যালেন্স আপডেট হবে।');
    $('transferAmount').value = '';
    $('transferNote').value = '';
    await loadData();
  });
}

async function confirmTransfer(id) {
  await guarded(null, async () => {
    await api('/api/transfers/confirm', { method: 'POST', body: { id: Number(id) } });
    await loadData();
  });
}

async function createStaff() {
  const name = $('staffName').value.trim();
  const phone = $('staffPhone').value.trim();
  const pin = $('staffPin').value.trim();
  if (!name || !phone || !pin) return toast('সব ঘর পূরণ করুন', true);
  await guarded($('createStaffBtn'), async () => {
    await api('/api/users', {
      method: 'POST',
      body: { name, phone, pin, role: $('staffRole').value, reports_to: parseInt($('staffBoss').value, 10) || undefined, assigned_unit: $('staffUnit').value || 'all' },
    });
    toast('নতুন কর্মী যুক্ত হয়েছে। প্রথম লগইনে তিনি নতুন পিন দেবেন।');
    ['staffName', 'staffPhone', 'staffPin'].forEach((id) => { $(id).value = ''; });
    await loadData();
  });
}

async function toggleUser(id, status) {
  await guarded(null, async () => {
    await api('/api/users/status', { method: 'POST', body: { id: Number(id), status } });
    await loadData();
  });
}

async function resetUserPin(id) {
  const pin = prompt('অস্থায়ী নতুন পিন দিন (৪–৮ সংখ্যা)। কর্মী প্রথম লগইনে এটি বদলাবেন।');
  if (!pin) return;
  await guarded(null, async () => {
    await api('/api/users/reset-pin', { method: 'POST', body: { id: Number(id), pin: pin.trim() } });
    toast('পিন রিসেট হয়েছে');
  });
}

// ====== পিন পরিবর্তন ======
function openPinModal(forced) {
  pinForced = !!forced;
  $('pinErr').textContent = '';
  ['pinOld', 'pinNew', 'pinNew2'].forEach((id) => { $(id).value = ''; });
  $('pinCancelBtn').classList.toggle('hidden', pinForced);
  $('pinModalTitle').textContent = pinForced ? '🔑 নতুন পিন দিন (আবশ্যক)' : '🔑 পিন পরিবর্তন';
  $('pinModal').classList.remove('hidden');
}

async function savePin() {
  $('pinErr').textContent = '';
  const old_pin = $('pinOld').value.trim();
  const new_pin = $('pinNew').value.trim();
  if (new_pin !== $('pinNew2').value.trim()) { $('pinErr').textContent = 'নতুন পিন দুইবার একই হতে হবে'; return; }
  await guarded($('pinSaveBtn'), async () => {
    try {
      await api('/api/change-pin', { method: 'POST', body: { old_pin, new_pin } });
    } catch (e) { $('pinErr').textContent = e.message; return; }
    currentUser.must_change_pin = false;
    $('pinModal').classList.add('hidden');
    toast('পিন পরিবর্তন হয়েছে');
    await loadData();
  });
}

// ====== রেন্ডার ======
function userName(id) {
  const u = appData.users.find((x) => x.id === id);
  return u ? u.name : '—';
}
function unitName(key) {
  const u = appData.units.find((x) => x.unit_key === key);
  return u ? u.unit_name : key;
}

function renderAll() {
  renderUnitSelects();
  renderDashboard();
  renderMortality();
  renderWallet();
  renderInvestments();
  renderStaff();
  renderDaily();
  renderDues();
  renderClosings();
  renderBatches();
  renderUnitList();
  renderStock();
  renderHealth();
  renderAnimals();
}

function renderDashboard() {
  const by = appData.summary.byUnit;
  const keys = unitFilter === 'all' ? Object.keys(by) : [unitFilter];
  const sum = (type, field) => keys.reduce((s, k) => s + ((by[k] && by[k][type] && by[k][type][field]) || 0), 0);
  const income = sum('income', 'total');
  const expense = sum('expense', 'total');
  const capex = sum('capex', 'total');
  const profit = income - expense;
  const receivable = sum('income', 'due');
  const payable = sum('expense', 'due') + sum('capex', 'due');
  const loss = keys.reduce((s, k) => s + ((by[k] && by[k].loss) || 0), 0);
  const cashFlow = sum('income', 'paid') - sum('expense', 'paid') - sum('capex', 'paid');

  const card = (label, val, color) =>
    `<div class="card flat"><div class="stat-label">${esc(label)}</div><div class="stat-val" style="${color ? 'color:' + color : ''}">${esc(val)} ৳</div></div>`;
  let html =
    card('মোট বিক্রি (আয়)', fmt(income), 'var(--green)') +
    card('মোট খরচ', fmt(expense), 'var(--red)') +
    card('লাভ / ক্ষতি (আয় − খরচ)', fmt(profit), profit >= 0 ? 'var(--green)' : 'var(--red)') +
    card('অবকাঠামো (CapEx)', fmt(capex), 'var(--blue)') +
    card('বাকি পাওনা (ক্রেতার কাছে)', fmt(receivable), 'var(--amber)') +
    card('বাকি দেনা (পরিশোধ বাকি)', fmt(payable), 'var(--amber)') +
    card('মৃত্যুজনিত আনুমানিক ক্ষতি', fmt(loss), 'var(--red)');
  {
    const us = appData.units.filter((u) => keys.includes(u.unit_key));
    const dead = us.reduce((a, u) => a + (u.total_dead || 0), 0);
    const all = us.reduce((a, u) => a + (u.current_stock || 0) + (u.total_dead || 0), 0);
    html += `<div class="card flat"><div class="stat-label">মৃত্যুহার (মোট)</div><div class="stat-val" style="color:var(--red)">${all > 0 ? ((dead / all) * 100).toFixed(1) : '0.0'}%</div></div>`;
  }
  if (currentUser.role === 'admin' && appData.invest_summary) {
    const inv = appData.invest_summary;
    if (unitFilter === 'all') {
      html += card('মোট মূলধন', fmt(inv.invest));
      html += card('হাতে নগদ ক্যাশ', fmt(inv.invest - inv.withdraw + cashFlow), 'var(--primary)');
    } else {
      html += card('নগদ প্রবাহ (এই সেকশন)', fmt(cashFlow), 'var(--primary)');
    }
  }
  $('kpiGrid').innerHTML = html;

  $('stockGrid').innerHTML = appData.units.filter((u) => u.active !== 0 || u.current_stock > 0).map((u) => `
    <div style="background:#f8fafc; padding:10px; border-radius:8px; border:1px solid var(--border);">
      <div style="font-weight:700; font-size:14px;">${esc(u.unit_name)}</div>
      <div style="font-size:18px; font-weight:700; color:var(--primary);">${fmt(u.current_stock)} টি</div>
      <div style="font-size:11px; color:var(--red);">মৃত্যু: ${fmt(u.total_dead)} টি | মৃত্যুহার: ${mortRate(u).toFixed(1)}%</div>
    </div>`).join('');

  const role = currentUser.role;
  const btn = (act, kind, id, cls, label) => `<button class="btn btn-sm ${cls}" data-act="${act}" data-kind="${kind}" data-id="${esc(id)}">${label}</button>`;
  const actionsFor = (kind, item) => {
    let out = '';
    if (role === 'manager' && item.status === 'pending_verify' && isMyJunior(item.entered_by)) out += btn('status', kind, item.id, 'btn-amber', '✔️ যাচাই');
    if (role === 'admin') {
      out += btn('status-approve', kind, item.id, 'btn-green', '✅ অনুমোদন');
      out += btn('status-void', kind, item.id, 'btn-outline', '🚫 বাতিল');
    }
    return out;
  };

  const pendingTx = appData.transactions.filter((t) => t.status === 'pending_verify' || t.status === 'pending_approve');
  const pendingMort = appData.mortality.filter((m) => m.status === 'pending_verify' || m.status === 'pending_approve');
  const pc = pendingTx.length + pendingMort.length;
  $('recoveryBanner').classList.toggle('hidden', !(currentUser.role === 'admin' && appData.has_recovery === false));
  $('navPending').textContent = pc;
  $('navPending').classList.toggle('hidden', pc === 0);
  $('viewLabel').textContent = unitFilter === 'all' ? 'দেখছেন: সব সেকশন' : 'দেখছেন: ' + unitName(unitFilter);
  const box = $('pendingBox');
  if (!pendingTx.length && !pendingMort.length) {
    box.classList.add('hidden');
  } else {
    box.classList.remove('hidden');
    let h = pendingTx.map((t) => `
      <div class="list-item">
        <div>
          <b>${esc(t.category)}</b> (${esc(unitName(t.unit))}) - <b>${fmt(t.total_amount)} ৳</b><br>
          <small class="muted">এন্ট্রি: ${esc(userName(t.entered_by))} | তারিখ: ${esc(t.date)} | ${esc(STATUS_LABEL[t.status])}</small>
          ${t.has_photo ? `<br><a href="#" data-act="photo" data-kind="tx" data-id="${esc(t.id)}" style="font-size:12px;">🖼️ ভাউচার ছবি দেখুন</a>` : ''}
        </div>
        <div class="actions">${actionsFor('tx', t)}</div>
      </div>`).join('');
    h += pendingMort.map((m) => `
      <div class="list-item">
        <div>
          <b>🩺 ${m.event_type === 'death' ? 'প্রাণী মৃত্যু' : 'নতুন জন্ম'} (${esc(unitName(m.unit))}) - ${fmt(m.count)} টি</b><br>
          <small class="muted">${esc(m.reason)} | এন্ট্রি: ${esc(userName(m.entered_by))} | ${esc(STATUS_LABEL[m.status])}</small>
          ${m.has_photo ? `<br><a href="#" data-act="photo" data-kind="mort" data-id="${esc(m.id)}" style="font-size:12px;">🖼️ ছবি দেখুন</a>` : ''}
        </div>
        <div class="actions">${actionsFor('mort', m)}</div>
      </div>`).join('');
    $('pendingList').innerHTML = h;
  }

  const approved = appData.transactions.filter((t) => t.status === 'approved' && (unitFilter === 'all' || t.unit === unitFilter));
  $('ledgerList').innerHTML = approved.slice(0, 40).map((t) => {
    const detail = t.unit_mode === 'dual' ? `${fmt(t.qty)} টি / ${fmt(t.weight_kg)} কেজি` : t.unit_mode === 'weight' ? `${fmt(t.weight_kg)} কেজি` : t.qty ? `${fmt(t.qty)} টি` : 'থোক';
    const badge = t.type === 'income' ? 'badge-green' : t.type === 'capex' ? 'badge-blue' : 'badge-red';
    return `<div class="list-item">
      <div>
        <span class="badge ${badge}">${esc(TYPE_LABEL[t.type] || '')}</span>
        <b>${esc(t.category)}</b> (${esc(unitName(t.unit))})<br>
        <small class="muted">${esc(t.date)} | পরিমাণ: ${esc(detail)} | ${esc(t.note)}</small>
        ${t.due_amount > 0 ? `<br><small style="color:var(--red)">বাকি: ${fmt(t.due_amount)} ৳ (${esc(t.party_name)})</small>` : ''}
      </div>
      <div style="text-align:right;">
        <b style="font-size:15px;">${fmt(t.total_amount)} ৳</b>
        ${t.has_photo ? `<br><a href="#" data-act="photo" data-kind="tx" data-id="${esc(t.id)}" style="font-size:11px;">📷 ছবি</a>` : ''}
        ${role === 'admin' ? `<br>${btn('correct', 'tx', t.id, 'btn-amber', '✏️ সংশোধন')} ${btn('status-void', 'tx', t.id, 'btn-outline', '🚫 বাতিল')}` : ''}
        ${t.corrects_id ? `<br><small class="muted">সংশোধিত (#${esc(t.corrects_id)}): ${esc(t.correction_reason)}</small>` : ''}
      </div>
    </div>`;
  }).join('') || '<p class="muted">কোনো অনুমোদিত লেনদেন নেই</p>';
}

function renderMortality() {
  const rates = appData.units.filter((u) => u.active !== 0 || u.total_dead > 0).map((u) => `<div class="list-item"><div><b>${unitIcon(u)} ${esc(u.unit_name)}</b><br><small class="muted">বর্তমান স্টক ${fmt(u.current_stock)} | মোট মৃত্যু ${fmt(u.total_dead)}</small></div><b style="color:${mortRate(u) > 5 ? 'var(--red)' : 'var(--primary)'}">${mortRate(u).toFixed(1)}%</b></div>`).join('');
  $('mortalityList').innerHTML = (rates ? `<h4 style="margin:0 0 6px;">মৃত্যুহার (%)</h4>${rates}<h4 style="margin:12px 0 6px;">সাম্প্রতিক রেকর্ড</h4>` : '') + appData.mortality.map((m) => `
    <div class="list-item">
      <div>
        <b>${m.event_type === 'death' ? '💀 মৃত্যু' : '🐣 জন্ম'} - ${esc(unitName(m.unit))} (${fmt(m.count)} টি)</b><br>
        <small class="muted">${esc(m.date)} | ${esc(m.reason)}</small>
      </div>
      <span class="badge ${m.status === 'approved' ? 'badge-green' : 'badge-amber'}">${esc(STATUS_LABEL[m.status])}</span>
    </div>`).join('') || '<p class="muted">কোনো রেকর্ড নেই</p>';
}

function renderWallet() {
  $('walletBalances').innerHTML = appData.wallets.map((w) => `
    <div class="list-item">
      <div><b>${esc(w.name)}</b><br><small class="muted">প্রাপ্ত: ${fmt(w.received)}৳ + নগদ বিক্রি: ${fmt(w.cash_in)}৳ − নগদ খরচ: ${fmt(w.cash_out)}৳ − হস্তান্তর: ${fmt(w.sent)}৳${w.pending_out > 0 ? ` (অপেক্ষমান ${fmt(w.pending_out)}৳)` : ''}</small></div>
      <div style="font-weight:700; font-size:16px; color:${w.balance >= 0 ? 'var(--primary)' : 'var(--red)'}">${fmt(w.balance)} ৳</div>
    </div>`).join('') || '<p class="muted">কোনো কর্মী নেই</p>';

  $('transferTo').innerHTML = appData.users
    .filter((u) => u.id !== currentUser.id && u.status === 'active')
    .map((u) => `<option value="${esc(u.id)}">${esc(u.name)}</option>`).join('');

  $('transferList').innerHTML = appData.transfers.map((t) => {
    const canConfirm = t.confirmed === 0 && t.to_user_id === currentUser.id;
    const right = t.confirmed === 1
      ? '<span class="badge badge-green">✔️ গৃহীত</span>'
      : canConfirm
      ? `<button class="btn btn-sm btn-green" data-act="confirm-transfer" data-id="${esc(t.id)}">🤝 গ্রহণ করেছি</button>`
      : '<span class="badge badge-amber">অপেক্ষমান</span>';
    return `<div class="list-item">
      <div>
        <b>${esc(userName(t.from_user_id))} ➔ ${esc(userName(t.to_user_id))} : ${fmt(t.amount)} ৳</b><br>
        <small class="muted">${esc(t.date)} | ${esc(t.note)}</small>
      </div>
      <div>${right}</div>
    </div>`;
  }).join('') || '<p class="muted">কোনো ক্যাশ হস্তান্তর নেই</p>';
}

function renderInvestments() {
  if (currentUser.role !== 'admin') return;
  $('investmentList').innerHTML = appData.investments.map((i) => `
    <div class="list-item">
      <div><b>${esc(i.investor_name)}</b> (${esc(i.purpose)})<br><small class="muted">${esc(i.date)}</small></div>
      <div style="text-align:right;"><b style="color:${i.entry_type === 'invest' ? 'var(--green)' : 'var(--red)'}">${i.entry_type === 'invest' ? '+' : '−'}${fmt(i.amount)} ৳</b>
      ${i.purpose === 'লাভের ভাগ বিতরণ' || i.purpose === 'লাভ বিতরণ বাতিল (ফেরত)' ? '' : `<br><button class="btn btn-sm btn-amber" data-act="inv-edit" data-id="${esc(i.id)}">✏️</button> <button class="btn btn-sm btn-outline" data-act="inv-del" data-id="${esc(i.id)}">🗑️</button>`}</div>
    </div>`).join('') || '<p class="muted">কোনো এন্ট্রি নেই</p>';
}

function renderStaff() {
  if (currentUser.role !== 'admin') return;
  $('staffBoss').innerHTML = appData.users
    .filter((u) => (u.role === 'admin' || u.role === 'manager') && u.status === 'active')
    .map((u) => `<option value="${esc(u.id)}">${esc(u.name)}</option>`).join('');

  $('staffList').innerHTML = appData.users.map((u) => {
    const isAdmin = u.role === 'admin';
    const acts = isAdmin ? '' :
      `<button class="btn btn-sm btn-outline" data-act="toggle-user" data-id="${esc(u.id)}" data-status="${u.status === 'active' ? 'inactive' : 'active'}">${u.status === 'active' ? '⛔ বন্ধ' : '✅ চালু'}</button>
       <button class="btn btn-sm btn-outline" data-act="reset-pin" data-id="${esc(u.id)}">🔑 পিন রিসেট</button>`;
    return `<div class="list-item">
      <div><b>${esc(u.name)}</b> (${esc(ROLE_LABEL[u.role] || u.role)})<br><small class="muted">ফোন: ${esc(u.phone)}${u.role !== 'admin' ? ' | সেকশন: ' + esc(u.assigned_unit === 'all' || !u.assigned_unit ? 'সব' : unitName(u.assigned_unit)) + (u.reports_to ? ' | অধীনে: ' + esc(userName(u.reports_to)) : '') : ''}</small></div>
      <div class="actions"><span class="badge ${u.status === 'active' ? 'badge-blue' : 'badge-red'}">${u.status === 'active' ? 'সক্রিয়' : 'বন্ধ'}</span>${acts}</div>
    </div>`;
  }).join('');
}

// ====== v3: সেকশন/ব্যাচ সহায়ক ======
const KIND_ICON = { duck: '🦆', chicken: '🐔', goat: '🐐', gher: '🐟', other: '🌾' };
function unitIcon(u) { return KIND_ICON[u.kind] || '🌾'; }
function myUnits() {
  const act = appData.units.filter((u) => u.active !== 0);
  const as = currentUser.assigned_unit;
  if (currentUser.role === 'admin' || !as || as === 'all') return act;
  return act.filter((u) => u.unit_key === as);
}
function fillUnitSelect(id, opts = {}) {
  const el = $(id);
  if (!el) return;
  const prev = el.value;
  let h = '';
  if (opts.all) h += `<option value="${opts.all === true ? 'all' : ''}">${esc(opts.allLabel || 'সব সেকশন')}</option>`;
  h += (opts.every ? appData.units : myUnits()).map((u) => `<option value="${esc(u.unit_key)}">${unitIcon(u)} ${esc(u.unit_name)}</option>`).join('');
  el.innerHTML = h;
  if (prev && [...el.options].some((o) => o.value === prev)) el.value = prev;
}
function fillBatchSelect(id, unitKey, onlyOpen = true, emptyLabel = '— ব্যাচ ছাড়া —') {
  const el = $(id);
  if (!el) return;
  const prev = el.value;
  const list = (appData.batches || []).filter((b) => (!unitKey || b.unit === unitKey) && (!onlyOpen || b.status === 'open'));
  el.innerHTML = `<option value="">${esc(emptyLabel)}</option>` + list.map((b) => `<option value="${esc(b.id)}">${esc(b.name)}${b.status === 'closed' ? ' (শেষ)' : ''}</option>`).join('');
  if (prev && [...el.options].some((o) => o.value === prev)) el.value = prev;
}
function renderUnitSelects() {
  fillUnitSelect('txUnit');
  fillUnitSelect('mortUnit');
  fillUnitSelect('dailyUnit');
  fillUnitSelect('wUnit');
  fillUnitSelect('anUnit');
  fillUnitSelect('gUnit');
  fillUnitSelect('remUnit', { all: true, allLabel: 'সব সেকশন' });
  fillUnitSelect('batchUnit');
  fillUnitSelect('repUnit', { all: 'x', allLabel: 'সব সেকশন', every: true });
  fillUnitSelect('staffUnit', { all: true, allLabel: 'সব সেকশন (সীমাবদ্ধ নয়)' });
  refreshBatchSelects();
  // সাইডবারের সেকশন ফিল্টার
  const vis = currentUser.role === 'admin' || currentUser.assigned_unit === 'all' || !currentUser.assigned_unit ? appData.units.filter((u) => u.active !== 0 || u.current_stock > 0) : myUnits();
  let h = `<button class="nav-item${unitFilter === 'all' ? ' active' : ''}" data-unit="all"><span class="nav-ico">🌐</span>সব সেকশন</button>`;
  h += vis.map((u) => `<button class="nav-item${unitFilter === u.unit_key ? ' active' : ''}" data-unit="${esc(u.unit_key)}"><span class="nav-ico">${unitIcon(u)}</span>${esc(u.unit_name)}</button>`).join('');
  $('unitFilterBar').innerHTML = h;
}
function refreshBatchSelects() {
  if (!appData) return;
  fillBatchSelect('txBatch', $('txUnit').value);
  fillBatchSelect('mortBatch', $('mortUnit').value);
  fillBatchSelect('dailyBatch', $('dailyUnit').value);
  fillBatchSelect('wBatch', $('wUnit').value);
  fillBatchSelect('gBatch', $('gUnit').value, true, '— ব্যাচ বেছে নিন —');
  fillBatchSelect('vBatch', '', true, '— ব্যাচ বেছে নিন —');
  fillBatchSelect('repBatch', $('repUnit').value, false, 'সব ব্যাচ');
}
const mortRate = (u) => { const t = (u.current_stock || 0) + (u.total_dead || 0); return t > 0 ? (u.total_dead / t) * 100 : 0; };

// ====== v3: অফলাইন কিউ (IndexedDB) ======
const QUEUEABLE = ['/api/transactions', '/api/mortality', '/api/daily-logs', '/api/payments', '/api/stock/move', '/api/water-logs', '/api/growth-samples'];
let offlineMode = false;
function idb() {
  return new Promise((res, rej) => {
    if (!window.indexedDB) return rej(new Error('no idb'));
    const r = indexedDB.open('farm_hisab', 1);
    r.onupgradeneeded = () => { r.result.createObjectStore('queue', { keyPath: 'ref' }); r.result.createObjectStore('kv'); };
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function idbDo(store, mode, fn) {
  const d = await idb();
  return new Promise((res, rej) => {
    const t = d.transaction(store, mode);
    const req = fn(t.objectStore(store));
    t.oncomplete = () => { d.close(); res(req ? req.result : undefined); };
    t.onerror = () => { d.close(); rej(t.error); };
    t.onabort = () => { d.close(); rej(t.error); };
  });
}
const qAll = async () => { try { return (await idbDo('queue', 'readonly', (s) => s.getAll())) || []; } catch (e) { return []; } };
const qPut = (item) => idbDo('queue', 'readwrite', (s) => s.put(item));
const qDel = (ref) => idbDo('queue', 'readwrite', (s) => s.delete(ref));
async function cacheSave() {
  try { await idbDo('kv', 'readwrite', (s) => s.put({ user_id: currentUser.id, at: Date.now(), data: appData }, 'boot')); } catch (e) { /* ignore */ }
}
async function cacheLoad() {
  try { return await idbDo('kv', 'readonly', (s) => s.get('boot')); } catch (e) { return null; }
}
async function cacheClear() { try { await idbDo('kv', 'readwrite', (s) => s.delete('boot')); } catch (e) { /* ignore */ } }

async function updateNetBanner() {
  const el = $('netBanner');
  if (!el) return;
  const n = currentUser ? (await qAll()).filter((x) => x.user_id === currentUser.id).length : 0;
  const off = offlineMode || !navigator.onLine;
  if (!off && n === 0) { el.classList.add('hidden'); return; }
  el.classList.remove('hidden');
  el.classList.toggle('ok', !off);
  el.textContent = (off ? '📴 অফলাইন — সর্বশেষ সংরক্ষিত তথ্য দেখাচ্ছে। ' : '') + (n ? `${n} টি এন্ট্রি ফোনে জমা আছে, ইন্টারনেট পেলে নিজে থেকে পাঠানো হবে।` : 'নতুন এন্ট্রি ফোনে জমা থাকবে।');
}

let flushing = false;
async function flushQueue() {
  if (flushing || !token || !currentUser || !navigator.onLine) return;
  flushing = true;
  let sent = 0;
  try {
    const items = (await qAll()).filter((x) => x.user_id === currentUser.id).sort((a, b) => a.created - b.created);
    for (const it of items) {
      let res;
      try {
        res = await fetch(it.path, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }, body: JSON.stringify(it.body) });
      } catch (e) { break; }
      if (res.status === 401) break;
      if (res.ok) { await qDel(it.ref); sent++; continue; }
      let msg = 'ত্রুটি';
      try { msg = (await res.json()).error || msg; } catch (e) { /* ignore */ }
      if (res.status >= 500) break;
      await qDel(it.ref); // সার্ভার নাকচ করলে আর পাঠানো হবে না — ব্যবহারকারীকে জানানো হয়
      toast('জমা এন্ট্রি বাতিল হয়েছে: ' + msg, true);
    }
  } finally { flushing = false; }
  if (sent) { toast(`${sent} টি জমা এন্ট্রি পাঠানো হয়েছে`); await loadData(); }
  updateNetBanner();
}

// ====== v3: ক্যামেরা-ছবির সতর্কতা ======
function photoIsFresh(file) {
  // গ্যালারির পুরনো ছবি আটকাতে — ক্যামেরার ছবির সময় সাধারণত এখনকার কাছাকাছি
  return !file.lastModified || Math.abs(Date.now() - file.lastModified) <= 15 * 60 * 1000;
}

// ====== v3: সংশোধন ======
let corrId = null;
function startCorrection(id) {
  const t = appData.transactions.find((x) => String(x.id) === String(id));
  if (!t) return;
  corrId = t.id;
  switchTab('entry');
  $('corrBox').classList.remove('hidden');
  $('entryTitle').textContent = '✏️ এন্ট্রি সংশোধন';
  $('corrTitle').textContent = `✏️ সংশোধন মোড — পুরনো এন্ট্রি #${t.id}`;
  $('corrReason').value = '';
  $('txType').value = t.type;
  updateCategoryOptions();
  $('txCategory').value = t.category;
  $('txDate').value = t.date;
  $('txUnit').value = t.unit;
  refreshBatchSelects();
  $('txBatch').value = t.batch_id || '';
  setUnitMode(t.unit_mode);
  $('txQty').value = t.qty || '';
  $('txWeight').value = t.weight_kg || '';
  $('txRate').value = t.rate || '';
  $('txTotal').value = t.total_amount;
  $('txPaid').value = t.paid_amount;
  $('txParty').value = t.party_name || '';
  $('txNote').value = t.note || '';
  recalcDue();
}
function cancelCorrection() {
  corrId = null;
  $('corrBox').classList.add('hidden');
  $('entryTitle').textContent = '➕ নতুন আয়, খরচ বা অবকাঠামো এন্ট্রি';
}

// ====== v3: দৈনিক লগ, রিমাইন্ডার ======
let dailyRef = newRef();
const LOG_LABEL = { egg: '🥚 ডিম', feed_used: '🌾 খাদ্য (কেজি)', avg_weight: '⚖️ গড় ওজন (গ্রাম)', note: '📌 নোট' };
async function submitDaily() {
  const log_type = $('dailyType').value;
  const value = parseFloat($('dailyValue').value) || 0;
  if (log_type !== 'note' && value <= 0) return toast('পরিমাণ লিখুন', true);
  if (log_type === 'note' && !$('dailyNote').value.trim()) return toast('নোট লিখুন', true);
  await guarded($('submitDailyBtn'), async () => {
    const r = await api('/api/daily-logs', { method: 'POST', body: { date: $('dailyDate').value, unit: $('dailyUnit').value, batch_id: parseInt($('dailyBatch').value, 10) || undefined, log_type, value, note: $('dailyNote').value, client_ref: dailyRef } });
    toast(r.queued ? 'ফোনে জমা হয়েছে, ইন্টারনেট পেলে পাঠানো হবে' : 'লগ সংরক্ষিত হয়েছে');
    $('dailyValue').value = '';
    $('dailyNote').value = '';
    dailyRef = newRef();
    await loadData();
  });
}
async function createReminder() {
  const title = $('remTitle').value.trim();
  if (!title || !$('remDue').value) return toast('বিবরণ ও তারিখ দিন', true);
  await guarded($('createRemBtn'), async () => {
    await api('/api/reminders', { method: 'POST', body: { title, unit: $('remUnit').value || 'all', due_date: $('remDue').value } });
    toast('রিমাইন্ডার যোগ হয়েছে');
    $('remTitle').value = '';
    await loadData();
  });
}
function remRow(r, withBtn) {
  const overdue = r.status === 'open' && r.due_date < todayStr();
  const right = r.status === 'done' ? '<span class="badge badge-green">✔️ সম্পন্ন</span>'
    : withBtn ? `<button class="btn btn-sm btn-green" data-act="rem-done" data-id="${esc(r.id)}">✔️ করা হয়েছে</button>` : '';
  const del = currentUser.role !== 'staff' ? ` <button class="btn btn-sm btn-outline" data-act="rem-del" data-id="${esc(r.id)}">🗑️</button>` : '';
  return `<div class="list-item"><div><b>${esc(r.title)}</b><br><small class="${overdue ? '' : 'muted'}" style="${overdue ? 'color:var(--red)' : ''}">${esc(r.due_date)} | ${esc(r.unit === 'all' ? 'সব সেকশন' : unitName(r.unit))}${overdue ? ' | ⚠️ মেয়াদ পেরিয়েছে' : ''}</small></div><div>${right}${del}</div></div>`;
}
function renderDaily() {
  const today = todayStr();
  const logs = appData.daily_logs || [];
  const tl = logs.filter((l) => l.date === today);
  const sumBy = (type) => tl.filter((l) => l.log_type === type).reduce((s, l) => s + l.value, 0);
  $('dailyToday').innerHTML = tl.length
    ? `<div class="list-item"><div>🥚 ডিম: <b>${fmt(sumBy('egg'))}</b> টি &nbsp; 🌾 খাদ্য: <b>${fmt(sumBy('feed_used'))}</b> কেজি</div></div>`
    : '<p class="muted">আজ এখনও কোনো লগ নেই</p>';
  $('dailyList').innerHTML = logs.slice(0, 40).map((l) => `<div class="list-item"><div><b>${esc(LOG_LABEL[l.log_type] || l.log_type)}${l.log_type !== 'note' ? ': ' + fmt(l.value) : ''}</b> (${esc(unitName(l.unit))})<br><small class="muted">${esc(l.date)} | ${esc(userName(l.entered_by))}${l.note ? ' | ' + esc(l.note) : ''}</small></div></div>`).join('') || '<p class="muted">কোনো লগ নেই</p>';
  const rems = appData.reminders || [];
  $('remList').innerHTML = rems.map((r) => remRow(r, true)).join('') || '<p class="muted">কোনো রিমাইন্ডার নেই</p>';
  $('remCreateCard').classList.toggle('hidden', currentUser.role === 'staff');
  const soon = new Date(); soon.setDate(soon.getDate() + 3);
  const soonStr = `${soon.getFullYear()}-${pad(soon.getMonth() + 1)}-${pad(soon.getDate())}`;
  const due = rems.filter((r) => r.status === 'open' && r.due_date <= soonStr);
  $('remindBox').classList.toggle('hidden', !due.length);
  $('remindWidget').innerHTML = due.map((r) => remRow(r, true)).join('');
}

// ====== v3: বাকি খাতা ======
let duesMode = 'receivable';
let payTx = null;
let payRef = newRef();
function isMyJunior(uid) {
  const u = appData.users.find((x) => x.id === uid);
  return !!u && u.reports_to === currentUser.id;
}
function renderDues() {
  const recv = duesMode === 'receivable';
  $('duesTitle').textContent = recv ? 'বাকি পাওনা (ক্রেতার কাছে)' : 'বাকি দেনা (দোকান/ব্যবসায়ীকে দিতে হবে)';
  document.querySelectorAll('#duesModeBar .pill').forEach((p) => p.classList.toggle('active', p.dataset.mode === duesMode));
  const rows = (appData.dues || []).filter((d) => (recv ? d.type === 'income' : d.type !== 'income') && (unitFilter === 'all' || d.unit === unitFilter));
  const groups = {};
  rows.forEach((d) => { const k = (d.party_name || '').trim() || 'নাম নেই'; (groups[k] = groups[k] || []).push(d); });
  const names = Object.keys(groups).sort((a, b) => groups[b].reduce((s, d) => s + d.due_amount, 0) - groups[a].reduce((s, d) => s + d.due_amount, 0));
  $('duesList').innerHTML = names.map((n) => {
    const g = groups[n];
    const tot = g.reduce((s, d) => s + d.due_amount, 0);
    const bill = g.reduce((s, d) => s + d.total_amount, 0);
    const inner = g.map((d) => `<div class="list-item"><div><b>${esc(d.category)}</b> (${esc(unitName(d.unit))})<br><small class="muted">${esc(d.date)} | মোট ${fmt(d.total_amount)}৳ | পরিশোধ ${fmt(d.paid_amount)}৳ | <b style="color:var(--red)">বাকি ${fmt(d.due_amount)}৳</b></small></div><div><button class="btn btn-sm btn-green" data-act="pay" data-id="${esc(d.id)}">${recv ? '💵 আদায়' : '💸 পরিশোধ'}</button></div></div>`).join('');
    return `<details class="party"><summary><span>${esc(n)}</span><span style="color:var(--red)">${fmt(tot)} ৳ <small class="muted">/ বিল ${fmt(bill)}</small></span></summary>${inner}</details>`;
  }).join('') || '<p class="muted">কোনো বাকি নেই 🎉</p>';

  const role = currentUser.role;
  $('payList').innerHTML = (appData.payments || []).filter((p) => (recv ? p.type === 'income' : p.type !== 'income')).slice(0, 40).map((p) => {
    let act = '';
    if (role === 'manager' && p.status === 'pending_verify' && isMyJunior(p.entered_by)) act += `<button class="btn btn-sm btn-amber" data-act="pay-verify" data-id="${esc(p.id)}">✔️ যাচাই</button>`;
    if (role === 'admin' && (p.status === 'pending_verify' || p.status === 'pending_approve')) act += `<button class="btn btn-sm btn-green" data-act="pay-approve" data-id="${esc(p.id)}">✅ অনুমোদন</button>`;
    if (role === 'admin' && p.status !== 'void') act += `<button class="btn btn-sm btn-outline" data-act="pay-void" data-id="${esc(p.id)}">🚫 বাতিল</button>`;
    return `<div class="list-item"><div><b>${esc(p.party_name || 'নাম নেই')}</b> — ${fmt(p.amount)} ৳<br><small class="muted">${esc(p.date)} | ${esc(p.category)} | ${esc(userName(p.entered_by))}${p.note ? ' | ' + esc(p.note) : ''}</small></div><div class="actions"><span class="badge ${p.status === 'approved' ? 'badge-green' : p.status === 'void' ? 'badge-red' : 'badge-amber'}">${esc(STATUS_LABEL[p.status] || p.status)}</span>${act}</div></div>`;
  }).join('') || '<p class="muted">কোনো রেকর্ড নেই</p>';
}
function openPay(id) {
  const d = (appData.dues || []).find((x) => String(x.id) === String(id));
  if (!d) return;
  payTx = d;
  payRef = newRef();
  $('payInfo').textContent = `${d.party_name || 'নাম নেই'} — ${d.category} — বাকি ${fmt(d.due_amount)} ৳`;
  $('payAmount').value = d.due_amount;
  $('payDate').value = todayStr();
  $('payNote').value = '';
  $('payErr').textContent = '';
  $('payModal').classList.remove('hidden');
}
async function savePay() {
  const amount = parseFloat($('payAmount').value) || 0;
  if (amount <= 0) { $('payErr').textContent = 'সঠিক টাকা লিখুন'; return; }
  if (payTx && amount > payTx.due_amount) { $('payErr').textContent = 'বাকির চেয়ে বেশি হতে পারে না'; return; }
  await guarded($('paySaveBtn'), async () => {
    try {
      const r = await api('/api/payments', { method: 'POST', body: { tx_id: payTx.id, amount, date: $('payDate').value, note: $('payNote').value, client_ref: payRef } });
      $('payModal').classList.add('hidden');
      toast(r.queued ? 'ফোনে জমা হয়েছে, ইন্টারনেট পেলে পাঠানো হবে' : r.status === 'approved' ? 'সংরক্ষিত ও অনুমোদিত' : 'সংরক্ষিত, অনুমোদনের অপেক্ষায়');
      await loadData();
    } catch (e) { $('payErr').textContent = e.message; }
  });
}
async function payAction(id, action) {
  if (action === 'void' && !confirm('এই আদায়/পরিশোধ বাতিল করবেন?')) return;
  await guarded(null, async () => { await api('/api/payments/status', { method: 'POST', body: { id: Number(id), action } }); await loadData(); });
}

// ====== v3: ক্যাশ মিলানো ======
async function submitClose() {
  const counted = parseFloat($('closeCounted').value);
  if (!(counted >= 0)) return toast('গুনে পাওয়া টাকা লিখুন', true);
  await guarded($('submitCloseBtn'), async () => {
    const r = await api('/api/cash-closing', { method: 'POST', body: { counted, note: $('closeNote').value } });
    toast(r.diff === 0 ? 'ক্যাশ মিলেছে ✅' : `পার্থক্য ${fmt(r.diff)} ৳ — জমা হয়েছে`, r.diff !== 0);
    $('closeCounted').value = '';
    $('closeNote').value = '';
    await loadData();
  });
}
function renderClosings() {
  const isAdmin = currentUser.role === 'admin';
  $('closeCard').classList.toggle('hidden', isAdmin && !(appData.closings || []).length);
  $('submitCloseBtn').classList.toggle('hidden', isAdmin);
  $('closeCounted').closest('.row-2').classList.toggle('hidden', isAdmin);
  $('closeNote').closest('.form-group').classList.toggle('hidden', isAdmin);
  const me = appData.wallets.find((w) => w.user_id === currentUser.id);
  $('closeExpected').value = me ? fmt(me.balance) + ' ৳' : '—';
  $('closingList').innerHTML = (appData.closings || []).slice(0, 20).map((c) => `<div class="list-item"><div><b>${esc(userName(c.user_id))}</b> — ${esc(c.date)}<br><small class="muted">হিসাব ${fmt(c.expected)} | গণনা ${fmt(c.counted)}${c.note ? ' | ' + esc(c.note) : ''}</small></div><b style="color:${c.diff === 0 ? 'var(--green)' : 'var(--red)'}">${c.diff === 0 ? '✔️ মিলেছে' : (c.diff > 0 ? '+' : '') + fmt(c.diff) + ' ৳'}</b></div>`).join('');
}

// ====== v3: ব্যাচ ======
async function createBatch() {
  const name = $('batchName').value.trim();
  if (!name || !$('batchStart').value) return toast('নাম ও শুরুর তারিখ দিন', true);
  await guarded($('createBatchBtn'), async () => {
    await api('/api/batches', { method: 'POST', body: { unit: $('batchUnit').value, name, start_date: $('batchStart').value, initial_qty: parseInt($('batchQty').value, 10) || 0, note: $('batchNote').value } });
    toast('ব্যাচ শুরু হয়েছে');
    ['batchName', 'batchQty', 'batchNote'].forEach((id) => { $(id).value = ''; });
    await loadData();
  });
}
function renderBatches() {
  $('batchCreateCard').classList.toggle('hidden', currentUser.role === 'staff');
  $('batchList').innerHTML = (appData.batches || []).map((b) => `<div class="list-item"><div><b>${esc(b.name)}</b> (${esc(unitName(b.unit))})<br><small class="muted">শুরু ${esc(b.start_date)}${b.end_date ? ' | শেষ ' + esc(b.end_date) : ''} | শুরুর সংখ্যা ${fmt(b.initial_qty)}${b.note ? ' | ' + esc(b.note) : ''}</small></div><div class="actions"><span class="badge ${b.status === 'open' ? 'badge-blue' : 'badge-amber'}">${b.status === 'open' ? 'চলমান' : 'শেষ'}</span>${currentUser.role !== 'staff' ? `<button class="btn btn-sm btn-primary" data-act="batch-analysis" data-id="${esc(b.id)}">📊 বিশ্লেষণ</button>` : ''}<button class="btn btn-sm btn-outline" data-act="batch-report" data-id="${esc(b.id)}" data-unit="${esc(b.unit)}">📈 রিপোর্ট</button>${currentUser.role !== 'staff' ? `<button class="btn btn-sm btn-outline" data-act="batch-print" data-id="${esc(b.id)}">🖨️ প্রিন্ট/PDF</button>` : ''}${currentUser.role === 'admin' ? `<button class="btn btn-sm btn-outline" data-act="batch-edit" data-id="${esc(b.id)}">✏️ এডিট</button>` : ''}${currentUser.role === 'admin' && b.status === 'open' ? `<button class="btn btn-sm btn-amber" data-act="batch-close" data-id="${esc(b.id)}">🔒 শেষ করুন</button>` : ''}</div></div>`).join('') || '<p class="muted">কোনো ব্যাচ নেই</p>';
}

// ====== v3: রিপোর্ট ======
function setRange(kind) {
  const n = new Date();
  const ymd = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  let f; let t = n;
  if (kind === 'month') f = new Date(n.getFullYear(), n.getMonth(), 1);
  else if (kind === 'lastmonth') { f = new Date(n.getFullYear(), n.getMonth() - 1, 1); t = new Date(n.getFullYear(), n.getMonth(), 0); }
  else f = new Date(n.getFullYear(), 0, 1);
  $('repFrom').value = ymd(f);
  $('repTo').value = ymd(t);
}
async function runReport() {
  const from = $('repFrom').value; const to = $('repTo').value;
  if (!from || !to) return toast('তারিখ দিন', true);
  const q = new URLSearchParams({ from, to });
  if ($('repUnit').value && $('repUnit').value !== 'x') q.set('unit', $('repUnit').value);
  if ($('repBatch').value) q.set('batch', $('repBatch').value);
  await guarded($('repRunBtn'), async () => {
    const r = await api('/api/report?' + q.toString());
    renderReport(r);
  });
}
function renderReport(r) {
  const sum = (arr, f) => arr.reduce((s, x) => s + (x[f] || 0), 0);
  const inc = r.rows.filter((x) => x.type === 'income');
  const exp = r.rows.filter((x) => x.type === 'expense');
  const cap = r.rows.filter((x) => x.type === 'capex');
  const income = sum(inc, 'total'); const expense = sum(exp, 'total'); const capex = sum(cap, 'total');
  const loss = sum(r.mort.filter((m) => m.event_type === 'death'), 'loss');
  const dead = sum(r.mort.filter((m) => m.event_type === 'death'), 'cnt');
  const profit = income - expense;
  const kv = (l, v, c) => `<tr><td>${esc(l)}</td><td style="${c ? 'color:' + c + ';' : ''}font-weight:700;">${esc(v)}</td></tr>`;
  const group = (rows, keyFn, labelFn) => {
    const m = {};
    rows.forEach((x) => { const k = keyFn(x); const a = (m[k] = m[k] || { inc: 0, exp: 0, cap: 0 }); if (x.type === 'income') a.inc += x.total; else if (x.type === 'expense') a.exp += x.total; else a.cap += x.total; });
    return Object.keys(m).sort().map((k) => `<tr><td>${esc(labelFn(k))}</td><td>${fmt(m[k].inc)}</td><td>${fmt(m[k].exp)}</td><td>${fmt(m[k].cap)}</td><td style="font-weight:700;color:${m[k].inc - m[k].exp >= 0 ? 'var(--green)' : 'var(--red)'}">${fmt(m[k].inc - m[k].exp)}</td></tr>`).join('');
  };
  const head = (first) => `<tr><th>${first}</th><th>আয়</th><th>খরচ</th><th>CapEx</th><th>লাভ/ক্ষতি</th></tr>`;
  const catRows = {};
  r.rows.forEach((x) => { const k = x.type + '|' + x.category; const a = (catRows[k] = catRows[k] || { type: x.type, category: x.category, n: 0, total: 0, paid: 0, due: 0 }); a.n += x.n; a.total += x.total; a.paid += x.paid; a.due += x.due; });
  const catHtml = Object.values(catRows).sort((a, b) => b.total - a.total).map((c) => `<tr><td>${esc(TYPE_LABEL[c.type])}: ${esc(c.category)}</td><td>${fmt(c.n)}</td><td>${fmt(c.total)}</td><td>${fmt(c.paid)}</td><td>${fmt(c.due)}</td></tr>`).join('');
  const batchName = (id) => { if (!id || id === 'null') return 'ব্যাচ ছাড়া'; const b = (appData.batches || []).find((x) => String(x.id) === String(id)); return b ? b.name : '#' + id; };
  $('repOut').innerHTML = `
    <h3 style="margin:0 0 4px; font-size:16px;">রিপোর্ট: ${esc(r.from)} থেকে ${esc(r.to)}</h3>
    <p class="muted" style="margin:0 0 10px;">${esc($('repUnit').selectedOptions[0] ? $('repUnit').selectedOptions[0].textContent : '')} ${$('repBatch').value ? '| ব্যাচ: ' + esc($('repBatch').selectedOptions[0].textContent) : ''}</p>
    <table class="rep"><tbody>
      ${kv('মোট আয়', fmt(income) + ' ৳', 'var(--green)')}${kv('মোট খরচ (Operating)', fmt(expense) + ' ৳', 'var(--red)')}
      ${kv('নিট লাভ / ক্ষতি (আয় − খরচ)', fmt(profit) + ' ৳', profit >= 0 ? 'var(--green)' : 'var(--red)')}
      ${kv('অবকাঠামো (CapEx) — লাভ-ক্ষতির বাইরে', fmt(capex) + ' ৳', 'var(--blue)')}
      ${kv('মৃত্যু সংখ্যা', fmt(dead) + ' টি')}${kv('মৃত্যুজনিত আনুমানিক ক্ষতি (নগদ নয়)', fmt(loss) + ' ৳', 'var(--red)')}
      ${kv('বাকি পাওনা (এই সময়ের বিক্রি)', fmt(sum(inc, 'due')) + ' ৳', 'var(--amber)')}${kv('বাকি দেনা (এই সময়ের খরচ)', fmt(sum([...exp, ...cap], 'due')) + ' ৳', 'var(--amber)')}
    </tbody></table>
    <h4 style="margin:12px 0 6px;">খাত অনুযায়ী</h4>
    <table class="rep"><thead><tr><th>খাত</th><th>সংখ্যা</th><th>মোট</th><th>পরিশোধ</th><th>বাকি</th></tr></thead><tbody>${catHtml || '<tr><td colspan="5">তথ্য নেই</td></tr>'}</tbody></table>
    <h4 style="margin:12px 0 6px;">মাস অনুযায়ী</h4>
    <table class="rep"><thead>${head('মাস')}</thead><tbody>${group(r.rows, (x) => x.ym, (k) => k)}</tbody></table>
    <h4 style="margin:12px 0 6px;">সেকশন অনুযায়ী</h4>
    <table class="rep"><thead>${head('সেকশন')}</thead><tbody>${group(r.rows, (x) => x.unit, unitName)}</tbody></table>
    <h4 style="margin:12px 0 6px;">ব্যাচ অনুযায়ী</h4>
    <table class="rep"><thead>${head('ব্যাচ')}</thead><tbody>${group(r.rows, (x) => String(x.batch_id), batchName)}</tbody></table>
    <p class="muted" style="margin-top:8px;">তৈরি: ${esc(new Date().toLocaleString('bn-BD'))} | ${esc(currentUser.name)}</p>`;
}

// ====== v3: কর্মী/সেকশন, অডিট, ব্যাকআপ ======
async function createUnit() {
  const name = $('unitName').value.trim();
  if (!name) return toast('সেকশনের নাম দিন', true);
  await guarded($('createUnitBtn'), async () => {
    await api('/api/units', { method: 'POST', body: { name, kind: $('unitKind').value, initial_stock: parseInt($('unitStock').value, 10) || 0 } });
    toast('সেকশন যোগ হয়েছে');
    $('unitName').value = '';
    await loadData();
  });
}
function renderUnitList() {
  if (currentUser.role !== 'admin') return;
  $('unitList').innerHTML = appData.units.map((u) => `<div class="list-item"><div><b>${unitIcon(u)} ${esc(u.unit_name)}</b><br><small class="muted">স্টক ${fmt(u.current_stock)} | মৃত্যু ${fmt(u.total_dead)}</small></div><button class="btn btn-sm btn-outline" data-act="unit-toggle" data-id="${esc(u.unit_key)}" data-status="${u.active !== 0 ? '0' : '1'}">${u.active !== 0 ? '⛔ বন্ধ করুন' : '✅ চালু করুন'}</button></div>`).join('');
}
async function loadAudit() {
  await guarded($('loadAuditBtn'), async () => {
    const r = await api('/api/audit');
    $('auditList').innerHTML = r.logs.map((l) => `<div class="list-item"><div><b>${esc(l.action)}</b> — ${esc(l.target_table)}${l.target_id ? ' #' + esc(l.target_id) : ''}<br><small class="muted">${esc(l.details)}</small></div><small class="muted" style="text-align:right;">${esc(l.user_name || '—')}<br>${esc(l.created_at)}</small></div>`).join('') || '<p class="muted">খালি</p>';
  });
}
async function downloadBackup() {
  await guarded($('backupBtn'), async () => {
    const data = await api('/api/backup');
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `farm-gher-backup-${todayStr()}.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    toast('ব্যাকআপ ডাউনলোড হয়েছে');
  });
}

// ====== v4: পিন পুনরুদ্ধার ======
async function doRecover() {
  $('recErr').textContent = '';
  const phone = $('recPhone').value.trim();
  const code = $('recCodeIn').value.trim();
  const new_pin = $('recNew').value.trim();
  if (!phone || !code || !new_pin) { $('recErr').textContent = 'সব ঘর পূরণ করুন'; return; }
  await guarded($('recSubmitBtn'), async () => {
    try {
      await api('/api/recover', { method: 'POST', body: { phone, code, new_pin } });
    } catch (e) { $('recErr').textContent = e.message; return; }
    $('recoverModal').classList.add('hidden');
    $('loginPhone').value = phone;
    ['recCodeIn', 'recNew'].forEach((id) => { $(id).value = ''; });
    toast('পিন বদলেছে। নতুন পিন দিয়ে লগইন করুন। নিরাপত্তার জন্য লগইনের পর নতুন পুনরুদ্ধার কোড বানিয়ে নিন।');
  });
}
async function genRecovery() {
  const pin = $('recPin').value.trim();
  if (!pin) return toast('বর্তমান পিন দিন', true);
  await guarded($('recGenBtn'), async () => {
    const r = await api('/api/recovery-code', { method: 'POST', body: { pin } });
    $('recCode').textContent = r.code;
    $('recOut').classList.remove('hidden');
    $('recPin').value = '';
    appData.has_recovery = true;
    renderDashboard();
  });
}

// ====== v4: গুদাম ======
let smType = 'in';
let smRef = newRef();
const KIND_LABEL = { feed: '🌾', medicine: '💊', other: '📦' };
function setSmType(t) {
  smType = t;
  document.querySelectorAll('#smTypeBar .pill').forEach((p) => p.classList.toggle('active', p.dataset.mode === t));
  $('smUseBox').classList.toggle('hidden', t !== 'out');
  $('smQtyLabel').textContent = t === 'adjust' ? 'কমবেশি (কমলে ঋণাত্মক, যেমন -2)' : 'পরিমাণ';
  $('smNoteLabel').textContent = t === 'adjust' ? 'সংশোধনের কারণ (আবশ্যক)' : 'নোট';
}
function itemUnit(id) { const i = (appData.stock_items || []).find((x) => x.id === id); return i ? i.unit : ''; }
function itemName(id) { const i = (appData.stock_items || []).find((x) => x.id === id); return i ? i.name : '#' + id; }
async function submitStockMove() {
  const qty = parseFloat($('smQty').value);
  if (!$('smItem').value) return toast('আগে একটি পণ্য যোগ করুন', true);
  if (!qty) return toast('পরিমাণ লিখুন', true);
  if (smType === 'out' && !$('smUnit').value) return toast('সেকশন বাছুন', true);
  await guarded($('smSaveBtn'), async () => {
    const r = await api('/api/stock/move', { method: 'POST', body: {
      item_id: parseInt($('smItem').value, 10), move_type: smType, qty, date: $('smDate').value, note: $('smNote').value,
      unit: smType === 'out' ? $('smUnit').value : undefined,
      batch_id: smType === 'out' ? parseInt($('smBatch').value, 10) || undefined : undefined, client_ref: smRef,
    } });
    toast(r.queued ? 'ফোনে জমা হয়েছে, ইন্টারনেট পেলে পাঠানো হবে' : 'গুদাম হালনাগাদ হয়েছে');
    $('smQty').value = ''; $('smNote').value = '';
    smRef = newRef();
    await loadData();
  });
}
async function createStockItem() {
  const name = $('siName').value.trim();
  const unit = $('siUnit').value.trim();
  if (!name || !unit) return toast('নাম ও একক লিখুন', true);
  await guarded($('siCreateBtn'), async () => {
    await api('/api/stock/items', { method: 'POST', body: { name, kind: $('siKind').value, unit, kg_per_unit: parseFloat($('siKg').value) || 0, min_level: parseFloat($('siMin').value) || 0, opening_qty: parseFloat($('siOpen').value) || 0 } });
    toast('পণ্য যোগ হয়েছে');
    ['siName', 'siUnit'].forEach((id) => { $(id).value = ''; });
    await loadData();
  });
}
function renderStock() {
  const items = appData.stock_items || [];
  const act = items.filter((i) => i.active);
  const prev = $('smItem').value;
  $('smItem').innerHTML = act.map((i) => `<option value="${esc(i.id)}">${KIND_LABEL[i.kind] || ''} ${esc(i.name)} (${fmt(i.current_qty)} ${esc(i.unit)})</option>`).join('') || '<option value="">— আগে পণ্য যোগ করুন —</option>';
  if (prev && [...$('smItem').options].some((o) => o.value === prev)) $('smItem').value = prev;
  fillUnitSelect('smUnit');
  fillBatchSelect('smBatch', $('smUnit').value);
  $('stockItemCreate').classList.toggle('hidden', currentUser.role === 'staff');
  $('siKgBox').classList.toggle('hidden', $('siKind').value !== 'feed');
  const low = items.filter((i) => i.active && i.min_level > 0 && i.current_qty <= i.min_level);
  $('lowStockBox').classList.toggle('hidden', !low.length);
  $('lowStockList').innerHTML = low.map((i) => `<div class="list-item"><div><b>${esc(i.name)}</b></div><b style="color:var(--red)">${fmt(i.current_qty)} ${esc(i.unit)} (সীমা ${fmt(i.min_level)})</b></div>`).join('');
  $('stockItemList').innerHTML = items.map((i) => {
    const isLow = i.active && i.min_level > 0 && i.current_qty <= i.min_level;
    return `<div class="list-item"><div><b>${KIND_LABEL[i.kind] || ''} ${esc(i.name)}</b>${i.active ? '' : ' <span class="badge badge-amber">বন্ধ</span>'}<br><small class="muted">${i.kind === 'feed' ? '১ ' + esc(i.unit) + ' = ' + fmt(i.kg_per_unit) + ' কেজি | ' : ''}সতর্কতা: ${fmt(i.min_level)} ${esc(i.unit)}</small></div><b style="font-size:16px; color:${isLow ? 'var(--red)' : 'var(--primary)'}">${fmt(i.current_qty)} ${esc(i.unit)}${isLow ? ' ⚠️' : ''}</b></div>`;
  }).join('') || '<p class="muted">কোনো পণ্য নেই</p>';
  const TL = { in: '⬇️ জমা', out: '⬆️ ব্যবহার', adjust: '🛠️ সংশোধন' };
  $('stockMoveList').innerHTML = (appData.stock_moves || []).slice(0, 40).map((m) => `<div class="list-item"><div><b>${TL[m.move_type]}: ${esc(itemName(m.item_id))} — ${fmt(m.qty)} ${esc(itemUnit(m.item_id))}</b>${m.status === 'void' ? ' <span class="badge badge-red">বাতিল</span>' : ''}<br><small class="muted">${esc(m.date)}${m.unit ? ' | ' + esc(unitName(m.unit)) : ''} | ${esc(userName(m.entered_by))}${m.note ? ' | ' + esc(m.note) : ''}</small></div><div>${currentUser.role === 'admin' && m.status === 'ok' ? `<button class="btn btn-sm btn-outline" data-act="sm-void" data-id="${esc(m.id)}">🚫 বাতিল</button>` : ''}</div></div>`).join('') || '<p class="muted">কোনো এন্ট্রি নেই</p>';
}

// ====== v4: কর্মী বেতন (মালিক) ======
let workersData = null;
let moneyCtx = null; // { kind: 'advance'|'payment'|'payout', id }
let moneyRef = newRef();
async function loadWorkers() {
  if (currentUser.role !== 'admin') return;
  try { workersData = await api('/api/workers'); renderWorkers(); } catch (e) { toast(e.message, true); }
}
async function createWorker() {
  const name = $('wName').value.trim();
  if (!name) return toast('নাম লিখুন', true);
  await guarded($('wCreateBtn'), async () => {
    await api('/api/workers', { method: 'POST', body: { name, title: $('wTitle').value, phone: $('wPhone').value, unit: $('wUnit').value, monthly_salary: parseFloat($('wSalary').value) || 0 } });
    toast('কর্মী যোগ হয়েছে');
    ['wName', 'wTitle', 'wPhone', 'wSalary'].forEach((id) => { $(id).value = ''; });
    await loadWorkers();
  });
}
async function accrue() {
  if (!$('accMonth').value) return toast('মাস বাছুন', true);
  await guarded($('accrueBtn'), async () => {
    const r = await api('/api/workers/accrue', { method: 'POST', body: { month: $('accMonth').value } });
    toast(r.added ? `${r.added} জনের বেতন যোগ হয়েছে` : 'এই মাসের বেতন আগেই যোগ করা আছে');
    await loadWorkers();
  });
}
function renderWorkers() {
  if (!workersData) return;
  fillUnitSelect('wUnit', { all: '', allLabel: '— নির্ধারিত নেই —' });
  const wname = (id) => { const w = workersData.workers.find((x) => x.id === id); return w ? w.name : '#' + id; };
  $('workerList').innerHTML = workersData.workers.map((w) => `
    <div class="list-item"><div><b>${esc(w.name)}</b> ${w.active ? '' : '<span class="badge badge-amber">বন্ধ</span>'}<br><small class="muted">${esc(w.title)} | ${esc(w.unit ? unitName(w.unit) : 'সেকশন নেই')} | মাসিক ${fmt(w.monthly_salary)}৳</small><br><b style="color:${w.balance > 0 ? 'var(--red)' : 'var(--green)'}">${w.balance > 0 ? 'বকেয়া বেতন' : w.balance < 0 ? 'অগ্রিম আগাম (কাটা হবে)' : 'বকেয়া নেই'}: ${fmt(Math.abs(w.balance))} ৳</b></div>
    <div class="actions">${w.active ? `<button class="btn btn-sm btn-amber" data-act="w-adv" data-id="${esc(w.id)}">💸 অগ্রিম</button><button class="btn btn-sm btn-green" data-act="w-pay" data-id="${esc(w.id)}">✅ বেতন দিন</button>` : ''}<button class="btn btn-sm btn-outline" data-act="w-toggle" data-id="${esc(w.id)}">${w.active ? '⛔' : '✅'}</button></div></div>`).join('') || '<p class="muted">কোনো কর্মী নেই</p>';
  const KL = { accrual: '📅 বেতন বকেয়া', advance: '💸 অগ্রিম', payment: '✅ বেতন দেওয়া' };
  $('workerLedger').innerHTML = workersData.ledger.slice(0, 60).map((e) => `<div class="list-item"><div><b>${KL[e.kind]}: ${esc(wname(e.worker_id))} — ${fmt(e.amount)} ৳</b>${e.status === 'void' ? ' <span class="badge badge-red">বাতিল</span>' : ''}<br><small class="muted">${esc(e.date)} | মাস ${esc(e.month)}${e.note ? ' | ' + esc(e.note) : ''}</small></div><div>${e.status === 'ok' ? `<button class="btn btn-sm btn-outline" data-act="w-void" data-id="${esc(e.id)}">🚫</button>` : ''}</div></div>`).join('') || '<p class="muted">কোনো এন্ট্রি নেই</p>';
}
function openMoney(ctxObj, title, info, amount) {
  moneyCtx = ctxObj; moneyRef = newRef();
  $('moneyTitle').textContent = title; $('moneyInfo').textContent = info;
  $('moneyAmount').value = amount || ''; $('moneyDate').value = todayStr(); $('moneyNote').value = ''; $('moneyErr').textContent = '';
  $('moneyModal').classList.remove('hidden');
}
async function saveMoney() {
  const amount = parseFloat($('moneyAmount').value) || 0;
  if (amount <= 0) { $('moneyErr').textContent = 'সঠিক টাকা লিখুন'; return; }
  const c = moneyCtx;
  await guarded($('moneySaveBtn'), async () => {
    try {
      if (c.kind === 'payout') await api('/api/profit-payouts', { method: 'POST', body: { partner_id: Number(c.id), amount, date: $('moneyDate').value, note: $('moneyNote').value } });
      else await api('/api/workers/pay', { method: 'POST', body: { worker_id: Number(c.id), kind: c.kind, amount, date: $('moneyDate').value, note: $('moneyNote').value, client_ref: moneyRef } });
    } catch (e) { $('moneyErr').textContent = e.message; return; }
    $('moneyModal').classList.add('hidden');
    toast('সংরক্ষিত হয়েছে');
    if (c.kind === 'payout') await loadPartners(); else await loadWorkers();
    loadData();
  });
}

// ====== v4: অংশীদার ======
let psData = null;
async function loadPartners() {
  if (currentUser.role !== 'admin') return;
  const q = new URLSearchParams({ from: $('psFrom').value || todayStr().slice(0, 8) + '01', to: $('psTo').value || todayStr() });
  try { psData = await api('/api/profit-share?' + q.toString()); renderPartners(); } catch (e) { toast(e.message, true); }
}
async function createPartner() {
  const name = $('pName').value.trim(); const pct = parseFloat($('pPct').value) || 0;
  if (!name || pct <= 0) return toast('নাম ও শতাংশ দিন', true);
  await guarded($('pCreateBtn'), async () => {
    await api('/api/partners', { method: 'POST', body: { name, share_percent: pct } });
    toast('অংশীদার যোগ হয়েছে');
    $('pName').value = ''; $('pPct').value = '';
    await loadPartners();
  });
}
function renderPartners() {
  if (!psData) return;
  const d = psData;
  const pName = (id) => { const p = d.partners.find((x) => x.id === id); return p ? p.name : '#' + id; };
  $('psSummary').innerHTML = `
    <table class="rep"><tbody>
      <tr><td>${esc(d.from)} থেকে ${esc(d.to)} পর্যন্ত নিট লাভ</td><td style="font-weight:700;color:${d.net_period >= 0 ? 'var(--green)' : 'var(--red)'}">${fmt(d.net_period)} ৳</td></tr>
      <tr><td>শুরু থেকে এখন পর্যন্ত মোট নিট লাভ</td><td style="font-weight:700;">${fmt(d.net_alltime)} ৳</td></tr>
      <tr><td>মালিকের নিজের ভাগ</td><td style="font-weight:700;">${fmt(d.owner_percent)}% (এই সময়ে ${fmt(d.net_period * d.owner_percent / 100)} ৳)</td></tr>
    </tbody></table>
    ${d.partners.map((p) => `<div class="list-item"><div><b>${esc(p.name)}</b> — ${fmt(p.share_percent)}% ${p.active ? '' : '<span class="badge badge-amber">বন্ধ</span>'}<br><small class="muted">এই সময়ে ভাগ: ${fmt(p.period_share)}৳ | শুরু থেকে মোট প্রাপ্য: ${fmt(p.alltime_share)}৳ | এ পর্যন্ত দেওয়া: ${fmt(p.paid)}৳</small><br><b style="color:${p.due > 0 ? 'var(--red)' : 'var(--green)'}">এখনও দেওয়া বাকি: ${fmt(p.due)} ৳</b></div>
      <div class="actions"><button class="btn btn-sm btn-green" data-act="p-pay" data-id="${esc(p.id)}" data-name="${esc(p.name)}">💵 দিন</button><button class="btn btn-sm btn-outline" data-act="p-toggle" data-id="${esc(p.id)}" data-status="${p.active ? '0' : '1'}">${p.active ? '⛔' : '✅'}</button></div></div>`).join('') || '<p class="muted">কোনো অংশীদার নেই</p>'}`;
  $('payoutList').innerHTML = d.payouts.slice(0, 40).map((x) => `<div class="list-item"><div><b>${esc(pName(x.partner_id))} — ${fmt(x.amount)} ৳</b>${x.status === 'void' ? ' <span class="badge badge-red">বাতিল</span>' : ''}<br><small class="muted">${esc(x.date)}${x.note ? ' | ' + esc(x.note) : ''}</small></div><div>${x.status === 'ok' ? `<button class="btn btn-sm btn-outline" data-act="p-void" data-id="${esc(x.id)}">🚫</button>` : ''}</div></div>`).join('') || '<p class="muted">কোনো বিতরণ নেই</p>';
}

// ====== v4: ব্যাচ বিশ্লেষণ ======
async function showBatchAnalysis(id) {
  await guarded(null, async () => {
    const a = await api('/api/batch-analysis?id=' + encodeURIComponent(id));
    const nz = (v, suf = '') => (v === null || v === undefined ? '—' : fmt(v) + suf);
    const row = (l, v, c, hint) => `<tr><td>${esc(l)}${hint ? `<br><small class="muted">${esc(hint)}</small>` : ''}</td><td style="font-weight:700;${c ? 'color:' + c + ';' : ''}">${v}</td></tr>`;
    $('batchAnalysis').innerHTML = `
      <p style="margin:0 0 8px;"><b>${esc(a.batch.name)}</b> (${esc(unitName(a.batch.unit))}) — ${fmt(a.days)} দিন${a.batch.status === 'open' ? ' (চলমান)' : ' (শেষ)'}</p>
      <table class="rep"><tbody>
        ${row('মোট বিক্রি', fmt(a.income) + ' ৳', 'var(--green)')}
        ${row('মোট খরচ', fmt(a.expense) + ' ৳', 'var(--red)')}
        ${row('নিট লাভ / ক্ষতি', fmt(a.net) + ' ৳', a.net >= 0 ? 'var(--green)' : 'var(--red)')}
        ${row('বিক্রি হয়েছে', `${fmt(a.sold_qty)} টি / ${fmt(a.sold_kg)} কেজি`)}
        ${row('প্রতি কেজিতে খরচ', nz(a.cost_per_kg, ' ৳'), '', 'মোট খরচ ÷ বিক্রিত কেজি')}
        ${row('প্রতি কেজিতে লাভ', nz(a.profit_per_kg, ' ৳'))}
        ${row('প্রতি পিসে লাভ', nz(a.profit_per_piece, ' ৳'))}
        ${row('খাদ্য ব্যবহার', a.feed_kg ? `${fmt(a.feed_kg)} কেজি (${esc(a.feed_source)} থেকে)` : '—')}
        ${row('FCR (খাদ্য ÷ বিক্রিত ওজন)', nz(a.fcr), a.fcr && a.fcr > 2.5 ? 'var(--red)' : '', 'যত কম তত ভালো। ফিড দেওয়ার সময় গুদাম থেকে "ব্যবহার" এন্ট্রি দিন।')}
        ${row('মৃত্যু', `${fmt(a.dead)} টি${a.mortality_pct === null ? '' : ' (' + a.mortality_pct + '%)'}`, 'var(--red)')}
        ${row('মৃত্যুজনিত আনুমানিক ক্ষতি', fmt(a.loss) + ' ৳', 'var(--red)', 'নগদ নয়, শুধু আনুমানিক')}
        ${row('অবকাঠামো (CapEx)', fmt(a.capex) + ' ৳', 'var(--blue)', 'লাভ-ক্ষতির বাইরে')}
      </tbody></table>
      <p class="muted">⚠️ শুধু যেসব এন্ট্রিতে এই ব্যাচ বাছা হয়েছে সেগুলোই ধরা হয়েছে। ব্যাচ বাছতে ভুলে গেলে হিসাব কম আসবে।</p>`;
    $('batchAnalysisCard').classList.remove('hidden');
    $('batchAnalysisCard').scrollIntoView({ behavior: 'smooth' });
  });
}

// ====== v5: পানির মান, নমুনা ওজন, টিকা, প্রিন্ট রিপোর্ট ======
// সাধারণ নির্দেশিকা সীমা (প্রজাতিভেদে ভিন্ন হতে পারে)
function waterFlags(w) {
  const f = [];
  if (w.do_mgl !== null && w.do_mgl !== undefined) {
    if (w.do_mgl < 3) f.push({ lvl: 'red', t: `অক্সিজেন বিপজ্জনক কম (${w.do_mgl})` });
    else if (w.do_mgl < 5) f.push({ lvl: 'amber', t: `অক্সিজেন কম (${w.do_mgl})` });
  }
  if (w.temp_c !== null && w.temp_c !== undefined) {
    if (w.temp_c > 35) f.push({ lvl: 'red', t: `পানি অতিরিক্ত গরম (${w.temp_c}°)` });
    else if (w.temp_c > 33) f.push({ lvl: 'amber', t: `পানি বেশি গরম (${w.temp_c}°)` });
  }
  if (w.ph !== null && w.ph !== undefined && (w.ph < 6.5 || w.ph > 9)) f.push({ lvl: w.ph < 6 || w.ph > 9.5 ? 'red' : 'amber', t: `pH সীমার বাইরে (${w.ph})` });
  return f;
}
let waterRef = newRef();
let growthRef = newRef();
const numOrUndef = (id) => { const v = $(id).value; return v === '' ? undefined : Number(v); };
async function submitWater() {
  const body = { date: $('wDate').value, unit: $('wUnit').value, batch_id: parseInt($('wBatch').value, 10) || undefined, do_mgl: numOrUndef('wDo'), temp_c: numOrUndef('wTemp'), ph: numOrUndef('wPh'), note: $('wNote').value, client_ref: waterRef };
  if (body.do_mgl === undefined && body.temp_c === undefined && body.ph === undefined) return toast('অন্তত একটি মান লিখুন', true);
  await guarded($('submitWaterBtn'), async () => {
    const r = await api('/api/water-logs', { method: 'POST', body });
    toast(r.queued ? 'ফোনে জমা হয়েছে, ইন্টারনেট পেলে পাঠানো হবে' : 'পানির মান সংরক্ষিত');
    ['wDo', 'wTemp', 'wPh', 'wNote'].forEach((id) => { $(id).value = ''; });
    waterRef = newRef();
    await loadData();
  });
}
async function submitGrowth() {
  const sample_count = parseInt($('gCount').value, 10);
  const total_weight_kg = parseFloat($('gKg').value);
  const batch_id = parseInt($('gBatch').value, 10);
  if (!batch_id) return toast('ব্যাচ বেছে নিন', true);
  if (!(sample_count > 0) || !(total_weight_kg > 0)) return toast('কয়টি ও মোট কেজি লিখুন', true);
  await guarded($('submitGrowthBtn'), async () => {
    const r = await api('/api/growth-samples', { method: 'POST', body: { date: $('gDate').value, unit: $('gUnit').value, batch_id, sample_count, total_weight_kg, note: $('gNote').value, client_ref: growthRef } });
    toast(r.queued ? 'ফোনে জমা হয়েছে, ইন্টারনেট পেলে পাঠানো হবে' : `গড় ওজন ${fmt(r.avg_g)} গ্রাম`);
    ['gCount', 'gKg', 'gNote'].forEach((id) => { $(id).value = ''; });
    growthRef = newRef();
    await loadData();
  });
}
const VACC_PREVIEW = {
  broiler: [[4, 'রাণীক্ষেত (ND)'], [8, 'গামবোরো ১ম'], [15, 'গামবোরো ২য়'], [22, 'রাণীক্ষেত বুস্টার']],
  duck: [[21, 'ডাক প্লেগ'], [30, 'ডাক কলেরা'], [45, 'কৃমিনাশক']],
  goat: [[60, 'কৃমিনাশক'], [100, 'পিপিআর'], [120, 'খুরা (FMD)']],
  fish: [[15, 'নমুনা ওজন ও পানি পরীক্ষা'], [30, 'ঐ'], [45, 'ঐ'], [60, 'ঐ'], [75, 'ঐ'], [90, 'ঐ']],
};
const VACC_LABEL = { broiler: 'ব্রয়লার / মুরগি', duck: 'হাঁস', goat: 'ছাগল', fish: 'মাছ / ঘের (নমুনা ওজন ও পরীক্ষা)' };
function addDays(ds, n) { const d = new Date(ds + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); }
function previewVaccine() {
  const start = $('vStart').value;
  const items = VACC_PREVIEW[$('vTpl').value] || [];
  $('vPreview').innerHTML = start ? items.map(([d, n]) => `${esc(addDays(start, d))} — ${esc(n)}`).join('<br>') : '';
}
async function makeVaccinePlan() {
  const batch_id = parseInt($('vBatch').value, 10);
  if (!batch_id) return toast('ব্যাচ বেছে নিন', true);
  if (!$('vStart').value) return toast('শুরুর তারিখ দিন', true);
  await guarded($('makeVaccineBtn'), async () => {
    const r = await api('/api/vaccine-plan', { method: 'POST', body: { batch_id, template: $('vTpl').value, start_date: $('vStart').value } });
    toast(r.created ? `${r.created}টি রিমাইন্ডার তৈরি হয়েছে (দৈনিক লগ ট্যাবে দেখুন)` : 'এই রিমাইন্ডারগুলো আগেই আছে');
    await loadData();
  });
}
function renderHealth() {
  if (!$('tab-health')) return;
  const isStaff = currentUser.role === 'staff';
  $('vaccineCard').classList.toggle('hidden', isStaff);
  if (!$('vTpl').options.length) { $('vTpl').innerHTML = Object.keys(VACC_LABEL).map((k) => `<option value="${k}">${esc(VACC_LABEL[k])}</option>`).join(''); previewVaccine(); }
  const bName = (id) => { const b = (appData.batches || []).find((x) => x.id === id); return b ? b.name : ''; };
  const water = appData.water_logs || [];
  $('waterList').innerHTML = water.slice(0, 20).map((w) => {
    const fl = waterFlags(w);
    const vals = [w.do_mgl !== null ? `O₂ ${w.do_mgl}` : '', w.temp_c !== null ? `${w.temp_c}°সে.` : '', w.ph !== null ? `pH ${w.ph}` : ''].filter(Boolean).join(' | ');
    const flags = fl.map((x) => `<span class="badge ${x.lvl === 'red' ? 'badge-red' : 'badge-amber'}">⚠️ ${esc(x.t)}</span>`).join(' ');
    return `<div class="list-item"><div><b>${esc(vals)}</b> (${esc(unitName(w.unit))}${w.batch_id ? ' • ' + esc(bName(w.batch_id)) : ''})<br><small class="muted">${esc(w.date)} | ${esc(userName(w.entered_by))}${w.note ? ' | ' + esc(w.note) : ''}</small>${flags ? '<br>' + flags : ''}</div>${isStaff ? '' : `<div><button class="btn btn-sm btn-outline" data-act="water-void" data-id="${esc(w.id)}">🚫</button></div>`}</div>`;
  }).join('') || '<p class="muted">কোনো এন্ট্রি নেই</p>';
  const gs = appData.growth_samples || [];
  $('growthList').innerHTML = gs.slice(0, 20).map((g) => `<div class="list-item"><div><b>গড় ${fmt(g.avg_g)} গ্রাম</b> (${fmt(g.sample_count)}টি = ${fmt(g.total_weight_kg)} কেজি)<br><small class="muted">${esc(g.date)} | ${esc(bName(g.batch_id))} | ${esc(unitName(g.unit))}${g.note ? ' | ' + esc(g.note) : ''}</small></div>${isStaff ? '' : `<div><button class="btn btn-sm btn-outline" data-act="sample-void" data-id="${esc(g.id)}">🚫</button></div>`}</div>`).join('') || '<p class="muted">কোনো নমুনা নেই</p>';
  // ড্যাশবোর্ড সতর্কতা: শেষ ২ দিন
  const from = addDays(todayStr(), -2);
  const alerts = [];
  water.filter((w) => w.date >= from && (unitFilter === 'all' || w.unit === unitFilter)).forEach((w) => waterFlags(w).forEach((x) => alerts.push({ w, x })));
  $('waterAlertBox').classList.toggle('hidden', !alerts.length);
  $('waterAlertList').innerHTML = alerts.slice(0, 8).map(({ w, x }) => `<div class="list-item"><div><b>${esc(unitName(w.unit))}</b> — ${esc(x.t)}<br><small class="muted">${esc(w.date)}</small></div><span class="badge ${x.lvl === 'red' ? 'badge-red' : 'badge-amber'}">${x.lvl === 'red' ? 'জরুরি' : 'সতর্ক'}</span></div>`).join('');
}
async function printBatchReport(id) {
  await guarded(null, async () => {
    const [a, h] = await Promise.all([api('/api/batch-analysis?id=' + encodeURIComponent(id)), api('/api/batch-health?id=' + encodeURIComponent(id))]);
    const nz = (v, suf = '') => (v === null || v === undefined ? '—' : fmt(v) + suf);
    const tr = (l, v) => `<tr><td>${esc(l)}</td><td><b>${v}</b></td></tr>`;
    const wRows = h.water.slice(0, 15).map((w) => `<tr><td>${esc(w.date)}</td><td>${nz(w.do_mgl)}</td><td>${nz(w.temp_c)}</td><td>${nz(w.ph)}</td></tr>`).join('');
    const sRows = h.samples.map((g) => `<tr><td>${esc(g.date)}</td><td>${fmt(g.sample_count)}</td><td>${fmt(g.total_weight_kg)}</td><td>${fmt(g.avg_g)}</td></tr>`).join('');
    const rRows = h.reminders.map((r) => `<tr><td>${esc(r.due_date)}</td><td>${esc(r.title)}</td><td>${r.status === 'done' ? 'সম্পন্ন' : 'বাকি'}</td></tr>`).join('');
    $('printSheet').innerHTML = `
      <div style="display:flex;align-items:center;gap:10px;"><img src="/logo.png" alt="" width="64" height="64" /><h1>এসকে গ্রীন এগ্রো ফার্ম — ব্যাচ রিপোর্ট</h1></div>
      <div>${esc(a.batch.name)} (${esc(unitName(a.batch.unit))}) | শুরু ${esc(a.batch.start_date)}${a.batch.end_date ? ' | শেষ ' + esc(a.batch.end_date) : ' | চলমান'} | ${fmt(a.days)} দিন | শুরুর সংখ্যা ${fmt(a.batch.initial_qty)}</div>
      <div class="muted">তৈরির তারিখ: ${esc(todayStr())}</div>
      <h2>আয়-ব্যয় ও দক্ষতা</h2>
      <table><tbody>
        ${tr('মোট বিক্রি', fmt(a.income) + ' ৳')}${tr('মোট খরচ', fmt(a.expense) + ' ৳')}${tr('নিট লাভ / ক্ষতি', fmt(a.net) + ' ৳')}
        ${tr('বিক্রি', `${fmt(a.sold_qty)} টি / ${fmt(a.sold_kg)} কেজি`)}${tr('প্রতি কেজিতে খরচ', nz(a.cost_per_kg, ' ৳'))}${tr('প্রতি কেজিতে লাভ', nz(a.profit_per_kg, ' ৳'))}
        ${tr('খাদ্য ব্যবহার', a.feed_kg ? fmt(a.feed_kg) + ' কেজি' : '—')}${tr('FCR', nz(a.fcr))}
        ${tr('মৃত্যু', `${fmt(a.dead)} টি${a.mortality_pct === null ? '' : ' (' + a.mortality_pct + '%)'}`)}${tr('মৃত্যুজনিত আনুমানিক ক্ষতি', fmt(a.loss) + ' ৳')}${tr('অবকাঠামো খরচ (লাভ-ক্ষতির বাইরে)', fmt(a.capex) + ' ৳')}
      </tbody></table>
      <h2>বৃদ্ধি (নমুনা ওজন)</h2>
      ${h.samples.length ? `<table><thead><tr><th>তারিখ</th><th>কয়টি</th><th>মোট কেজি</th><th>গড় গ্রাম</th></tr></thead><tbody>${sRows}</tbody></table>
        <div>আনুমানিক জীবিত: ${fmt(h.est_live)} টি | আনুমানিক মোট ওজন: ${nz(h.est_biomass_kg, ' কেজি')} | দৈনিক বৃদ্ধি: ${nz(h.gain_g_per_day, ' গ্রাম')}</div>` : '<div>কোনো নমুনা ওজন নেই</div>'}
      <h2>পানির মান (সাম্প্রতিক)</h2>
      ${h.water.length ? `<table><thead><tr><th>তারিখ</th><th>অক্সিজেন</th><th>তাপমাত্রা</th><th>pH</th></tr></thead><tbody>${wRows}</tbody></table>` : '<div>কোনো এন্ট্রি নেই</div>'}
      ${h.reminders.length ? `<h2>টিকা / কাজের তালিকা</h2><table><thead><tr><th>তারিখ</th><th>কাজ</th><th>অবস্থা</th></tr></thead><tbody>${rRows}</tbody></table>` : ''}
      <p style="margin-top:14px;font-size:12px;">শুধু যেসব এন্ট্রিতে এই ব্যাচ বাছা হয়েছে সেগুলো ধরা হয়েছে। জীবিত সংখ্যা ও ওজন আনুমানিক।</p>`;
    document.body.classList.add('print-sheet');
    const done = () => { document.body.classList.remove('print-sheet'); window.removeEventListener('afterprint', done); };
    window.addEventListener('afterprint', done);
    window.print();
  });
}

// ====== v6: পশুর তালিকা (ট্যাগ, ওজন, বাচ্চা, বিক্রি) ======
const SEX_LABEL = { M: 'পুরুষ', F: 'স্ত্রী', U: '' };
const ST_LABEL = { active: 'চলমান', sold: 'বিক্রি', dead: 'মৃত' };
let anRef = newRef();
function txLinkLabel(t, kind) {
  const used = (appData.animals || []).filter((a) => (kind === 'buy' ? a.purchase_tx_id : a.sale_tx_id) === t.id).length;
  return `#${t.id} ${t.date} ${t.category} (${fmt(t.qty)}টি, নিবন্ধিত ${used}/${fmt(t.qty)})${t.party_name ? ' — ' + t.party_name : ''}`;
}
function renderAnimalForm() {
  if (!appData) return;
  const born = $('anSource').value === 'born';
  const unit = $('anUnit').value;
  $('anDateLbl').textContent = born ? 'জন্মের তারিখ' : 'কেনার তারিখ';
  $('anPriceBox').classList.toggle('hidden', born);
  $('anTxBox').classList.toggle('hidden', born);
  $('anMotherBox').classList.toggle('hidden', !born);
  const moms = (appData.animals || []).filter((a) => a.unit === unit && a.sex === 'F' && a.status === 'active');
  const prevM = $('anMother').value;
  $('anMother').innerHTML = '<option value="">— মা বেছে নিন (ঐচ্ছিক) —</option>' + moms.map((a) => `<option value="${esc(a.id)}">${esc(a.tag)}</option>`).join('');
  if (prevM && [...$('anMother').options].some((o) => o.value === prevM)) $('anMother').value = prevM;
  const buys = (appData.transactions || []).filter((t) => t.unit === unit && t.type === 'expense' && t.status === 'approved' && t.stock_effect === 'in');
  const prevT = $('anTx').value;
  $('anTx').innerHTML = '<option value="">— বেছে নেব না —</option>' + buys.map((t) => `<option value="${esc(t.id)}">${esc(txLinkLabel(t, 'buy'))}</option>`).join('');
  if (prevT && [...$('anTx').options].some((o) => o.value === prevT)) $('anTx').value = prevT;
}
async function saveAnimals() {
  const born = $('anSource').value === 'born';
  const tags = $('anTags').value.split(/[,\n،]+/).map((x) => x.trim()).filter(Boolean);
  if (!tags.length) return toast('ট্যাগ / নম্বর লিখুন', true);
  const body = { unit: $('anUnit').value, source: born ? 'born' : 'bought', tags, sex: $('anSex').value, date: $('anDate').value, weight_kg: numOrUndef('anKg'), note: $('anNote').value, client_ref: anRef };
  if (born) body.mother_id = parseInt($('anMother').value, 10) || undefined;
  else { body.purchase_price = numOrUndef('anPrice'); body.purchase_tx_id = parseInt($('anTx').value, 10) || undefined; }
  await guarded($('anSaveBtn'), async () => {
    const r = await api('/api/animals', { method: 'POST', body });
    toast(r.duplicate ? 'আগেই যোগ হয়েছে' : `${fmt(r.created)}টি পশু যোগ হয়েছে`);
    ['anTags', 'anKg', 'anPrice', 'anNote'].forEach((id) => { $(id).value = ''; });
    anRef = newRef();
    await loadData();
  });
}
function renderAnimals() {
  if (!$('tab-animals') || !appData) return;
  renderAnimalForm();
  const all = (appData.animals || []).filter((a) => unitFilter === 'all' || a.unit === unitFilter);
  const f = $('anFilter').value;
  const q = $('anSearch').value.trim().toLowerCase();
  const rows = all.filter((a) => (f === 'all' || a.status === f) && (!q || a.tag.toLowerCase().includes(q)));
  const cnt = (st) => all.filter((a) => a.status === st).length;
  $('anSummary').textContent = `চলমান ${fmt(cnt('active'))}টি | বিক্রি ${fmt(cnt('sold'))}টি | মৃত ${fmt(cnt('dead'))}টি`;
  const isStaff = currentUser.role === 'staff';
  const tag = (id) => { const a = (appData.animals || []).find((x) => x.id === id); return a ? a.tag : ''; };
  $('anList').innerHTML = rows.slice(0, 200).map((a) => {
    const profit = a.status === 'sold' && a.purchase_price !== undefined ? a.sale_price - a.purchase_price : null;
    const info = [unitName(a.unit), SEX_LABEL[a.sex], a.source === 'born' ? '👶 নিজের' + (a.mother_id ? ' (মা ' + tag(a.mother_id) + ')' : '') : '🛒 কেনা', a.last_kg ? `⚖️ ${fmt(a.last_kg)} কেজি (${a.last_kg_date})` : ''].filter(Boolean).join(' | ');
    const money = isStaff ? '' : (a.status === 'sold' ? `<br><small>বিক্রি ${fmt(a.sale_price)}৳${a.purchase_price ? ' | কেনা ' + fmt(a.purchase_price) + '৳ | <b style="color:' + (profit >= 0 ? 'var(--green)' : 'var(--red)') + '">' + (profit >= 0 ? 'লাভ ' : 'ক্ষতি ') + fmt(Math.abs(profit)) + '৳</b>' : ''}</small>` : '');
    const btns = a.status === 'active'
      ? `<button class="btn btn-sm btn-outline" data-act="an-weight" data-id="${esc(a.id)}">⚖️ ওজন</button>${a.sex === 'F' ? `<button class="btn btn-sm btn-outline" data-act="an-kid" data-id="${esc(a.id)}">👶 বাচ্চা</button>` : ''}${isStaff ? '' : `<button class="btn btn-sm btn-green" data-act="an-sell" data-id="${esc(a.id)}">✅ বিক্রি</button><button class="btn btn-sm btn-amber" data-act="an-dead" data-id="${esc(a.id)}">☠️ মৃত</button>`}`
      : (isStaff ? '' : `<button class="btn btn-sm btn-outline" data-act="an-reopen" data-id="${esc(a.id)}">↩️ আবার চলমান</button>`);
    return `<div class="list-item"><div><b data-act="an-detail" data-id="${esc(a.id)}" style="cursor:pointer;text-decoration:underline;">${esc(a.tag)}</b> <span class="badge ${a.status === 'active' ? 'badge-blue' : a.status === 'sold' ? 'badge-green' : 'badge-red'}">${esc(ST_LABEL[a.status])}</span><br><small class="muted">${esc(info)}${a.status !== 'active' && a.status_date ? ' | ' + esc(a.status_date) : ''}</small>${money}</div><div class="actions">${btns}</div></div>`;
  }).join('') || '<p class="muted">কোনো পশু নেই</p>';
}
let anModalMode = null, anModalId = null;
function openAnimalModal(mode, id) {
  const a = (appData.animals || []).find((x) => String(x.id) === String(id));
  if (!a) return;
  anModalMode = mode; anModalId = a.id;
  $('anmErr').textContent = '';
  $('anmDate').value = todayStr(); $('anmVal').value = ''; $('anmNote').value = '';
  $('anmTxBox').classList.toggle('hidden', mode !== 'an-sell');
  $('anmValBox').classList.toggle('hidden', mode === 'an-dead');
  if (mode === 'an-weight') { $('anModalTitle').textContent = `⚖️ ওজন — ${a.tag}`; $('anModalInfo').textContent = a.last_kg ? `আগের ওজন: ${a.last_kg} কেজি (${a.last_kg_date})` : 'প্রথম ওজন'; $('anmValLbl').textContent = 'ওজন (কেজি)'; }
  else if (mode === 'an-sell') {
    $('anModalTitle').textContent = `✅ বিক্রি — ${a.tag}`;
    $('anModalInfo').textContent = 'আগে "নতুন হিসাব"-এ আয় (ছাগল/মুরগি/হাঁস বিক্রি) এন্ট্রি দিন ও অনুমোদন করান, তারপর এখানে সেটি বেছে নিন।';
    $('anmValLbl').textContent = 'এই পশুর বিক্রির দাম (৳)';
    const sells = (appData.transactions || []).filter((t) => t.unit === a.unit && t.type === 'income' && t.status === 'approved' && t.stock_effect === 'out');
    $('anmTx').innerHTML = '<option value="">— বেছে নিন —</option>' + sells.map((t) => `<option value="${esc(t.id)}">${esc(txLinkLabel(t, 'sell'))}</option>`).join('');
  } else { $('anModalTitle').textContent = `☠️ মৃত — ${a.tag}`; $('anModalInfo').textContent = 'আগে "মৃত্যু / স্টক" ট্যাবে মৃত্যু এন্ট্রি দিয়েছেন তো? এখানে শুধু এই পশুর অবস্থা বদলাবে, সংখ্যা বদলাবে না।'; }
  $('anModal').classList.remove('hidden');
}
async function saveAnimalModal() {
  const date = $('anmDate').value;
  const val = parseFloat($('anmVal').value);
  let path, body;
  if (anModalMode === 'an-weight') { if (!(val > 0)) { $('anmErr').textContent = 'ওজন লিখুন'; return; } path = '/api/animals/weight'; body = { animal_id: anModalId, date, weight_kg: val, note: $('anmNote').value }; }
  else if (anModalMode === 'an-sell') {
    const tx = parseInt($('anmTx').value, 10);
    if (!tx) { $('anmErr').textContent = 'বিক্রির এন্ট্রি বেছে নিন'; return; }
    if (!(val >= 0) || Number.isNaN(val)) { $('anmErr').textContent = 'বিক্রির দাম লিখুন'; return; }
    path = '/api/animals/status'; body = { id: anModalId, status: 'sold', date, sale_price: val, sale_tx_id: tx, note: $('anmNote').value };
  } else { path = '/api/animals/status'; body = { id: anModalId, status: 'dead', date, note: $('anmNote').value }; }
  await guarded($('anmSaveBtn'), async () => {
    try { await api(path, { method: 'POST', body }); } catch (e) { $('anmErr').textContent = e.message; throw e; }
    $('anModal').classList.add('hidden');
    toast('সংরক্ষিত হয়েছে');
    await loadData();
  });
}
async function showAnimalDetail(id) {
  await guarded(null, async () => {
    const d = await api('/api/animal?id=' + encodeURIComponent(id));
    const a = d.animal;
    $('anDetailTitle').textContent = `${a.tag} — বিস্তারিত`;
    const canEdit = currentUser.role !== 'staff';
    $('anDetail').innerHTML = `
      <p style="margin:0 0 6px;">${esc(unitName(a.unit))} | ${esc(SEX_LABEL[a.sex] || 'লিঙ্গ অজানা')} | ${a.source === 'born' ? 'নিজের বাচ্চা' : 'কেনা'} | ${esc(a.acquired_date)} | ${esc(ST_LABEL[a.status])}</p>
      ${a.purchase_price !== undefined ? `<p style="margin:0 0 6px;">কেনা দাম: ${fmt(a.purchase_price)}৳${a.status === 'sold' ? ` | বিক্রি: ${fmt(a.sale_price)}৳ | ${a.profit >= 0 ? 'লাভ' : 'ক্ষতি'} ${fmt(Math.abs(a.profit))}৳` : ''}</p>` : ''}
      <b>ওজনের ইতিহাস</b>${d.gain_g_per_day !== null ? ` <small class="muted">(দৈনিক গড় বৃদ্ধি ${fmt(d.gain_g_per_day)} গ্রাম)</small>` : ''}
      ${d.weights.map((w) => `<div class="list-item"><div>${esc(w.date)} — <b>${fmt(w.weight_kg)} কেজি</b>${w.note ? ' <small class="muted">' + esc(w.note) + '</small>' : ''}</div></div>`).join('') || '<p class="muted">কোনো ওজন নেই</p>'}
      <b>বাচ্চা (${fmt(d.kids.length)}টি)</b>
      ${d.kids.map((k) => `<div class="list-item"><div>${esc(k.tag)} <small class="muted">${esc(k.acquired_date)} | ${esc(ST_LABEL[k.status])}</small></div></div>`).join('') || '<p class="muted">কোনো বাচ্চা নেই</p>'}
      ${canEdit && currentUser.role === 'admin' ? `<button class="btn btn-sm btn-red" data-act="an-void" data-id="${esc(a.id)}">🗑️ ভুল এন্ট্রি মুছুন</button>` : ''}`;
    $('anDetailCard').classList.remove('hidden');
    $('anDetailCard').scrollIntoView({ behavior: 'smooth' });
  });
}

// ====== v7: মালিকের এডিট, ক্লাউড ব্যাকআপ ======
let editMode = null, editId = null;
function openEdit(mode, id) {
  editMode = mode; editId = Number(id);
  $('edErr').textContent = '';
  if (mode === 'inv') {
    const i = (appData.investments || []).find((x) => x.id === editId); if (!i) return;
    $('editTitle').textContent = '✏️ মূলধন এন্ট্রি এডিট';
    $('edALbl').textContent = 'নাম'; $('edA').value = i.investor_name; $('edA').type = 'text';
    $('edBLbl').textContent = 'টাকা (৳)'; $('edB').value = i.amount; $('edDate').value = i.date; $('edNote').value = i.purpose || '';
  } else {
    const b = (appData.batches || []).find((x) => x.id === editId); if (!b) return;
    $('editTitle').textContent = '✏️ ব্যাচ এডিট';
    $('edALbl').textContent = 'ব্যাচের নাম'; $('edA').value = b.name;
    $('edBLbl').textContent = 'শুরুর সংখ্যা (টি)'; $('edB').value = b.initial_qty; $('edDate').value = b.start_date; $('edNote').value = b.note || '';
  }
  $('editModal').classList.remove('hidden');
}
async function saveEdit() {
  const path = editMode === 'inv' ? '/api/investments/update' : '/api/batches/update';
  const body = editMode === 'inv'
    ? { id: editId, investor_name: $('edA').value, amount: parseFloat($('edB').value), date: $('edDate').value, purpose: $('edNote').value }
    : { id: editId, name: $('edA').value, initial_qty: parseInt($('edB').value, 10) || 0, start_date: $('edDate').value, note: $('edNote').value };
  await guarded($('edSaveBtn'), async () => {
    try { await api(path, { method: 'POST', body }); } catch (e) { $('edErr').textContent = e.message; throw e; }
    $('editModal').classList.add('hidden');
    toast('সংরক্ষিত হয়েছে');
    await loadData();
  });
}
async function loadCloudBackups() {
  try {
    const r = await api('/api/backups');
    $('backupList').innerHTML = !r.enabled ? '<p class="muted">ক্লাউড ব্যাকআপ চালু নেই</p>'
      : r.items.slice(0, 10).map((x) => `<div class="list-item"><div><b>${esc(x.key.replace('backup-', '').replace('.json', ''))}</b> <small class="muted">${fmt(Math.round(x.size / 1024))} KB</small></div><button class="btn btn-sm btn-outline" data-act="bk-get" data-key="${esc(x.key)}">⬇️</button></div>`).join('') || '<p class="muted">এখনো কোনো ব্যাকআপ হয়নি (রাত ২:৩০-এ প্রথমটি হবে, বা "এখনই ব্যাকআপ নিন" চাপুন)</p>';
  } catch (e) { $('backupList').innerHTML = ''; }
}
async function runCloudBackup() {
  await guarded($('backupRunBtn'), async () => { await api('/api/backups/run', { method: 'POST', body: {} }); toast('ক্লাউডে ব্যাকআপ হয়েছে'); await loadCloudBackups(); });
}
async function downloadCloudBackup(key) {
  await guarded(null, async () => {
    const data = await api('/api/backups/get?key=' + encodeURIComponent(key));
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = key;
    document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  });
}

// ====== CSV ======
async function exportCSV() {
  await guarded($('exportBtn'), async () => {
    const { rows } = await api('/api/export');
    const head = ['Date', 'Unit', 'Type', 'Category', 'Qty', 'Weight_Kg', 'Rate', 'Total', 'Paid', 'Due', 'Party', 'Note', 'Entered_By'];
    const cell = (v) => {
      let s = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // স্প্রেডশিট ফর্মুলা ইনজেকশন প্রতিরোধ
      return `"${s.replace(/"/g, '""')}"`;
    };
    const lines = [head.map(cell).join(',')];
    rows.forEach((t) => lines.push([t.date, t.unit, t.type, t.category, t.qty, t.weight_kg, t.rate, t.total_amount, t.paid_amount, t.due_amount, t.party_name, t.note, t.entered_name].map(cell).join(',')));
    const blob = new Blob(['﻿' + lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `farm-gher-hisab-${todayStr()}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  });
}

// ====== ইভেন্ট বাইন্ডিং (CSP-র জন্য inline handler নেই) ======
function bind() {
  $('loginBtn').addEventListener('click', doLogin);
  $('loginPin').addEventListener('keydown', (e) => { if (e.key === 'Enter') doLogin(); });
  $('loginPhone').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('loginPin').focus(); });
  $('logoutBtn').addEventListener('click', logout);
  $('refreshBtn').addEventListener('click', loadData);
  $('changePinBtn').addEventListener('click', () => openPinModal(false));
  $('pinSaveBtn').addEventListener('click', savePin);
  $('pinCancelBtn').addEventListener('click', () => { if (!pinForced) $('pinModal').classList.add('hidden'); });
  $('photoCloseBtn').addEventListener('click', () => { $('photoModal').classList.add('hidden'); $('photoModalImg').removeAttribute('src'); });

  $('tabBar').addEventListener('click', (e) => { const b = e.target.closest('.nav-item[data-tab]'); if (b) switchTab(b.dataset.tab); });
  $('unitFilterBar').addEventListener('click', (e) => { const b = e.target.closest('.nav-item'); if (b) setUnitFilter(b.dataset.unit); });
  $('menuBtn').addEventListener('click', openSidebar);
  $('sideBackdrop').addEventListener('click', closeSidebar);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeSidebar(); });
  $('unitModePills').addEventListener('click', (e) => { const b = e.target.closest('.pill'); if (b) setUnitMode(b.dataset.mode); });

  $('txType').addEventListener('change', updateCategoryOptions);
  $('txCategory').addEventListener('change', autoSelectUnitMode);
  ['txQty', 'txWeight', 'txRate'].forEach((id) => $(id).addEventListener('input', recalcTx));
  ['txTotal', 'txPaid'].forEach((id) => $(id).addEventListener('input', recalcDue));
  $('maundLink').addEventListener('click', (e) => { e.preventDefault(); convertMaund(); });
  $('txPhoto').addEventListener('change', (e) => handleImageUpload(e.target, 'tx', 'txPhotoPreview'));
  $('mortPhoto').addEventListener('change', (e) => handleImageUpload(e.target, 'mort', 'mortPhotoPreview'));

  $('submitTxBtn').addEventListener('click', submitTransaction);
  $('submitMortBtn').addEventListener('click', submitMortality);
  $('submitInvBtn').addEventListener('click', submitInvestment);
  $('submitTransferBtn').addEventListener('click', submitTransfer);
  $('createStaffBtn').addEventListener('click', createStaff);
  $('exportBtn').addEventListener('click', exportCSV);

  // v4
  $('forgotLink').addEventListener('click', (e) => { e.preventDefault(); $('recErr').textContent = ''; $('recPhone').value = $('loginPhone').value; $('recoverModal').classList.remove('hidden'); });
  $('recCancelBtn').addEventListener('click', () => $('recoverModal').classList.add('hidden'));
  $('recSubmitBtn').addEventListener('click', doRecover);
  $('recGenBtn').addEventListener('click', genRecovery);
  $('smTypeBar').addEventListener('click', (e) => { const b = e.target.closest('.pill'); if (b) setSmType(b.dataset.mode); });
  $('smUnit').addEventListener('change', () => fillBatchSelect('smBatch', $('smUnit').value));
  $('smSaveBtn').addEventListener('click', submitStockMove);
  $('siCreateBtn').addEventListener('click', createStockItem);
  $('siKind').addEventListener('change', () => $('siKgBox').classList.toggle('hidden', $('siKind').value !== 'feed'));
  $('wCreateBtn').addEventListener('click', createWorker);
  $('accrueBtn').addEventListener('click', accrue);
  $('moneySaveBtn').addEventListener('click', saveMoney);
  $('moneyCancelBtn').addEventListener('click', () => $('moneyModal').classList.add('hidden'));
  $('pCreateBtn').addEventListener('click', createPartner);
  $('psRunBtn').addEventListener('click', loadPartners);

  // v3
  ['txUnit', 'mortUnit', 'dailyUnit', 'repUnit', 'wUnit', 'gUnit'].forEach((id) => $(id).addEventListener('change', refreshBatchSelects));
  $('submitDailyBtn').addEventListener('click', submitDaily);
  $('anSaveBtn').addEventListener('click', saveAnimals);
  $('anUnit').addEventListener('change', renderAnimalForm);
  $('anSource').addEventListener('change', renderAnimalForm);
  $('anFilter').addEventListener('change', renderAnimals);
  $('anSearch').addEventListener('input', renderAnimals);
  $('anmSaveBtn').addEventListener('click', saveAnimalModal);
  $('anmCancelBtn').addEventListener('click', () => $('anModal').classList.add('hidden'));
  $('submitWaterBtn').addEventListener('click', submitWater);
  $('submitGrowthBtn').addEventListener('click', submitGrowth);
  $('makeVaccineBtn').addEventListener('click', makeVaccinePlan);
  ['vBatch', 'vTpl', 'vStart'].forEach((id) => $(id).addEventListener('change', previewVaccine));
  $('createRemBtn').addEventListener('click', createReminder);
  $('duesModeBar').addEventListener('click', (e) => { const b = e.target.closest('.pill'); if (b) { duesMode = b.dataset.mode; renderDues(); } });
  $('paySaveBtn').addEventListener('click', savePay);
  $('payCancelBtn').addEventListener('click', () => $('payModal').classList.add('hidden'));
  $('submitCloseBtn').addEventListener('click', submitClose);
  $('createBatchBtn').addEventListener('click', createBatch);
  $('repQuick').addEventListener('click', (e) => { const b = e.target.closest('.pill'); if (b) { setRange(b.dataset.range); runReport(); } });
  $('repRunBtn').addEventListener('click', runReport);
  $('repPrintBtn').addEventListener('click', () => window.print());
  $('createUnitBtn').addEventListener('click', createUnit);
  $('loadAuditBtn').addEventListener('click', loadAudit);
  $('backupBtn').addEventListener('click', downloadBackup);
  $('backupRunBtn').addEventListener('click', runCloudBackup);
  $('edSaveBtn').addEventListener('click', saveEdit);
  $('edCancelBtn').addEventListener('click', () => $('editModal').classList.add('hidden'));
  $('corrCancelBtn').addEventListener('click', cancelCorrection);
  window.addEventListener('online', () => { offlineMode = false; flushQueue(); loadData(); });
  window.addEventListener('offline', () => { offlineMode = true; updateNetBanner(); });

  // গতিশীল তালিকার বাটন
  document.addEventListener('click', (e) => {
    const el = e.target.closest('[data-act]');
    if (!el) return;
    const { act, kind, id, status } = el.dataset;
    if (act === 'photo') { e.preventDefault(); viewPhoto(kind, id); }
    else if (act === 'status') statusAction(kind, id, 'verify');
    else if (act === 'status-approve') statusAction(kind, id, 'approve');
    else if (act === 'status-void') statusAction(kind, id, 'void');
    else if (act === 'confirm-transfer') confirmTransfer(id);
    else if (act === 'toggle-user') toggleUser(id, status);
    else if (act === 'reset-pin') resetUserPin(id);
    else if (act === 'correct') startCorrection(id);
    else if (act === 'goto-security') switchTab('audit');
    else if (act === 'batch-analysis') showBatchAnalysis(id);
    else if (act === 'batch-print') printBatchReport(id);
    else if (act === 'inv-edit') openEdit('inv', id);
    else if (act === 'batch-edit') openEdit('batch', id);
    else if (act === 'inv-del') { if (confirm('এই মূলধন এন্ট্রি মুছে ফেলবেন? (অডিটে থাকবে)')) guarded(null, async () => { await api('/api/investments/delete', { method: 'POST', body: { id: Number(id) } }); await loadData(); }); }
    else if (act === 'rem-del') { if (confirm('রিমাইন্ডার মুছবেন?')) guarded(null, async () => { await api('/api/reminders/delete', { method: 'POST', body: { id: Number(id) } }); await loadData(); }); }
    else if (act === 'bk-get') downloadCloudBackup(el.dataset.key);
    else if (act === 'an-weight' || act === 'an-sell' || act === 'an-dead') openAnimalModal(act, id);
    else if (act === 'an-kid') { $('anSource').value = 'born'; const m = (appData.animals || []).find((x) => String(x.id) === String(id)); if (m) $('anUnit').value = m.unit; renderAnimalForm(); $('anMother').value = id; $('anTags').focus(); $('anTags').scrollIntoView({ behavior: 'smooth' }); }
    else if (act === 'an-detail') showAnimalDetail(id);
    else if (act === 'an-reopen') { if (confirm('আবার চলমান করবেন?')) guarded(null, async () => { await api('/api/animals/status', { method: 'POST', body: { id: Number(id), status: 'active' } }); await loadData(); }); }
    else if (act === 'an-void') { if (confirm('ভুল এন্ট্রি হিসেবে মুছে ফেলবেন? (শুধু ভুল করে যোগ হলে)')) guarded(null, async () => { await api('/api/animals/void', { method: 'POST', body: { id: Number(id) } }); $('anDetailCard').classList.add('hidden'); await loadData(); }); }
    else if (act === 'water-void') { if (confirm('এই পানির মান এন্ট্রি বাতিল করবেন?')) guarded(null, async () => { await api('/api/water-logs/void', { method: 'POST', body: { id: Number(id) } }); await loadData(); }); }
    else if (act === 'sample-void') { if (confirm('এই নমুনা ওজন বাতিল করবেন?')) guarded(null, async () => { await api('/api/growth-samples/void', { method: 'POST', body: { id: Number(id) } }); await loadData(); }); }
    else if (act === 'sm-void') { if (confirm('এই গুদাম এন্ট্রি বাতিল করবেন?')) guarded(null, async () => { await api('/api/stock/void', { method: 'POST', body: { id: Number(id) } }); await loadData(); }); }
    else if (act === 'w-adv' || act === 'w-pay') {
      const w = workersData.workers.find((x) => String(x.id) === String(id));
      if (act === 'w-adv') openMoney({ kind: 'advance', id }, '💸 অগ্রিম দিন', `${w.name} — এখন বকেয়া ${fmt(w.balance)} ৳`, 0);
      else openMoney({ kind: 'payment', id }, '✅ বেতন দিন', `${w.name} — বকেয়া বেতন ${fmt(w.balance)} ৳`, w.balance > 0 ? w.balance : 0);
    }
    else if (act === 'w-toggle') { const w = workersData.workers.find((x) => String(x.id) === String(id)); guarded(null, async () => { await api('/api/workers/update', { method: 'POST', body: { id: Number(id), monthly_salary: w.monthly_salary, active: !w.active } }); await loadWorkers(); }); }
    else if (act === 'w-void') { if (confirm('এই এন্ট্রি বাতিল করবেন? (খরচের এন্ট্রিও বাতিল হবে)')) guarded(null, async () => { await api('/api/workers/void', { method: 'POST', body: { id: Number(id) } }); await loadWorkers(); loadData(); }); }
    else if (act === 'p-pay') { const p = psData.partners.find((x) => String(x.id) === String(id)); openMoney({ kind: 'payout', id }, '💵 লাভের ভাগ দিন', `${p.name} — এখনও বাকি ${fmt(p.due)} ৳`, p.due > 0 ? p.due : 0); }
    else if (act === 'p-toggle') guarded(null, async () => { await api('/api/partners/status', { method: 'POST', body: { id: Number(id), active: status === '1' } }); await loadPartners(); });
    else if (act === 'p-void') { if (confirm('এই বিতরণ বাতিল করবেন?')) guarded(null, async () => { await api('/api/profit-payouts/void', { method: 'POST', body: { id: Number(id) } }); await loadPartners(); loadData(); }); }
    else if (act === 'pay') openPay(id);
    else if (act === 'pay-verify') payAction(id, 'verify');
    else if (act === 'pay-approve') payAction(id, 'approve');
    else if (act === 'pay-void') payAction(id, 'void');
    else if (act === 'rem-done') guarded(null, async () => { await api('/api/reminders/done', { method: 'POST', body: { id: Number(id) } }); await loadData(); });
    else if (act === 'batch-close') { if (confirm('ব্যাচ শেষ করবেন? এরপর এতে নতুন এন্ট্রি দেওয়া যাবে না।')) guarded(null, async () => { await api('/api/batches/close', { method: 'POST', body: { id: Number(id) } }); await loadData(); }); }
    else if (act === 'batch-report') {
      switchTab('reports');
      $('repUnit').value = el.dataset.unit; refreshBatchSelects(); $('repBatch').value = id;
      const b = (appData.batches || []).find((x) => String(x.id) === String(id));
      $('repFrom').value = b ? b.start_date : todayStr().slice(0, 4) + '-01-01'; $('repTo').value = todayStr();
      runReport();
    }
    else if (act === 'unit-toggle') guarded(null, async () => { await api('/api/units/status', { method: 'POST', body: { unit_key: id, active: status === '1' } }); await loadData(); });
  });
}

function boot() {
  bind();
  $('txDate').value = todayStr();
  $('mortDate').value = todayStr();
  $('dailyDate').value = todayStr();
  $('wDate').value = todayStr();
  $('anDate').value = todayStr();
  $('gDate').value = todayStr();
  $('vStart').value = todayStr();
  $('smDate').value = todayStr();
  $('accMonth').value = todayStr().slice(0, 7);
  $('psFrom').value = todayStr().slice(0, 8) + '01';
  $('psTo').value = todayStr();
  $('remDue').value = todayStr();
  $('batchStart').value = todayStr();
  setRange('month');
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
  if (navigator.geolocation) {
    navigator.geolocation.getCurrentPosition(
      (pos) => { gps = `${pos.coords.latitude.toFixed(4)}, ${pos.coords.longitude.toFixed(4)}`; },
      () => {}
    );
  }
  if (!token) return showLogin();
  api('/api/me')
    .then((r) => { currentUser = r.user; enterApp(); })
    .catch(async (e) => {
      if (e && e.offline) {
        // ইন্টারনেট নেই: সর্বশেষ সংরক্ষিত তথ্য দিয়ে অ্যাপ খোলা
        const c = await cacheLoad();
        if (c && c.data) {
          appData = c.data; currentUser = c.data.me; offlineMode = true;
          $('loginScreen').classList.add('hidden'); $('appScreen').classList.remove('hidden');
          applyRoleUI(); buildTypeOptions(); renderAll(); updateNetBanner();
          return;
        }
      }
      showLogin();
    });
}

document.addEventListener('DOMContentLoaded', boot);
