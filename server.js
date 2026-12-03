/* =====================================================================
 *  ASTRA Server v4.0  —  Production-grade
 *  Cải tiến: bảo mật, hiệu năng, ổn định, quan sát được.
 * ===================================================================== */
'use strict';

const express    = require('express');
const crypto     = require('crypto');
const cors       = require('cors');
const helmet     = require('helmet');
const fs         = require('fs');
const fsp        = require('fs/promises');
const path       = require('path');
const rateLimit  = require('express-rate-limit');

/* ---------------------------------------------------------------------
 * 0. CONFIG — đọc từ ENV, fail-fast nếu thiếu secret trong production
 * ------------------------------------------------------------------- */
const NODE_ENV     = process.env.NODE_ENV || 'development';
const PORT         = parseInt(process.env.PORT) || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const TRUST_PROXY  = process.env.TRUST_PROXY === '1';
const CORS_ORIGINS = (process.env.CORS_ORIGINS || '*').split(',').map(s => s.trim());
const DATA_DIR     = process.env.DATA_DIR || __dirname;

if (!ADMIN_SECRET) {
  if (NODE_ENV === 'production') {
    console.error('❌ FATAL: ADMIN_SECRET chưa được set trong production');
    process.exit(1);
  }
  console.warn('⚠️  ADMIN_SECRET mặc định — CHỈ DÙNG CHO DEV');
}
const SECRET = ADMIN_SECRET || 'ASTRA_DEV_ONLY_SECRET';

const app = express();
if (TRUST_PROXY) app.set('trust proxy', 1);

/* ---------------------------------------------------------------------
 * 1. LOGGER — structured, có level
 * ------------------------------------------------------------------- */
const LOG_LEVELS = { error: 0, warn: 1, info: 2, debug: 3 };
const LOG_LEVEL  = LOG_LEVELS[process.env.LOG_LEVEL || 'info'];

function log(level, msg, meta = {}) {
  if (LOG_LEVELS[level] > LOG_LEVEL) return;
  const entry = { t: new Date().toISOString(), level, msg, ...meta };
  const line = JSON.stringify(entry);
  if (level === 'error') console.error(line);
  else if (level === 'warn') console.warn(line);
  else console.log(line);
  // Ghi audit riêng (không blocking)
  if (meta.audit) {
    fsp.appendFile(path.join(DATA_DIR, 'audit.log'), line + '\n').catch(() => {});
  }
}

/* ---------------------------------------------------------------------
 * 2. MIDDLEWARE BẢO MẬT
 * ------------------------------------------------------------------- */
app.use(helmet({ contentSecurityPolicy: false }));

app.use(cors({
  origin: CORS_ORIGINS.includes('*') ? true : CORS_ORIGINS,
  credentials: false,
  methods: ['GET', 'POST'],
}));

app.use(express.json({ limit: '256kb', strict: true })); // giảm 5MB → 256KB
app.use(express.urlencoded({ extended: false, limit: '64kb' }));

// Request ID + thời gian xử lý
app.use((req, res, next) => {
  req.id = crypto.randomBytes(8).toString('hex');
  req.startedAt = Date.now();
  res.setHeader('X-Request-Id', req.id);
  res.on('finish', () => {
    const ms = Date.now() - req.startedAt;
    log('debug', 'request', { id: req.id, m: req.method, p: req.path, s: res.statusCode, ms });
  });
  next();
});

// Body guard: chặn payload quá lớn đã được xử lý bởi express.json limit

/* ---------------------------------------------------------------------
 * 3. DATABASE — atomic write, debounce, không blocking
 * ------------------------------------------------------------------- */
const DB_FILE         = path.join(DATA_DIR, 'keys.json');
const MATCHES_FILE    = path.join(DATA_DIR, 'matches.json');
const REPLAYS_FILE    = path.join(DATA_DIR, 'replays.json');
const CONFIGS_FILE    = path.join(DATA_DIR, 'configs.json');
const MOD_STATES_FILE = path.join(DATA_DIR, 'mod_states.json');

const DEFAULT_KEYS = [
  { key: "ASTRA-VIP-VTA8",  plan: "VIP",  durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: true,  registeredAt: null, history: [] },
  { key: "ASTRA-VIP-9999",  plan: "VIP",  durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: true,  registeredAt: null, history: [] },
  { key: "ASTRA-PRO-1111",  plan: "PRO",  durationDays: 14, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: false, registeredAt: null, history: [] },
  { key: "ASTRA-FREE-0000", plan: "FREE", durationDays: 3,  used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 1, hardLock: true,  registeredAt: null, history: [] }
];

function loadJSONSync(file, fallback) {
  try {
    if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf-8'));
  } catch (e) { log('error', 'DB load fail', { file, err: e.message }); }
  return fallback;
}

// Atomic write: ghi ra .tmp rồi rename — tránh hỏng file khi crash giữa chừng
async function atomicWrite(file, data) {
  const tmp = file + '.tmp';
  const json = JSON.stringify(data, null, 2);
  await fsp.writeFile(tmp, json, 'utf-8');
  await fsp.rename(tmp, file);
}

// Debounce: gom nhiều save trong 200ms thành 1 lần ghi
const saveQueues = new Map();
function scheduleSave(file, getter) {
  if (saveQueues.has(file)) return;
  saveQueues.set(file, setTimeout(async () => {
    saveQueues.delete(file);
    try { await atomicWrite(file, getter()); }
    catch (e) { log('error', 'DB save fail', { file, err: e.message }); }
  }, 200).unref?.());
}

let KEYS_DB    = loadJSONSync(DB_FILE, { keys: JSON.parse(JSON.stringify(DEFAULT_KEYS)) });
let MATCHES_DB = loadJSONSync(MATCHES_FILE, { matches: [] });
let REPLAYS_DB = loadJSONSync(REPLAYS_FILE, { replays: [] });
let CONFIGS_DB = loadJSONSync(CONFIGS_FILE, { configs: {} });
let MOD_STATES = loadJSONSync(MOD_STATES_FILE, { states: {} });

if (!KEYS_DB.keys) KEYS_DB = { keys: JSON.parse(JSON.stringify(DEFAULT_KEYS)) };
KEYS_DB.keys.forEach(k => {
  if (typeof k.hardLock === 'undefined') k.hardLock = false;
  if (typeof k.changeCount === 'undefined') k.changeCount = 0;
  if (typeof k.maxChanges === 'undefined') k.maxChanges = 3;
  if (!Array.isArray(k.history)) k.history = [];
  // Cắt history nếu quá dài — giữ 100 entry gần nhất
  if (k.history.length > 100) k.history = k.history.slice(-100);
});

const saveDB        = () => scheduleSave(DB_FILE,        () => KEYS_DB);
const saveMatches   = () => scheduleSave(MATCHES_FILE,   () => MATCHES_DB);
const saveReplays   = () => scheduleSave(REPLAYS_FILE,   () => REPLAYS_DB);
const saveConfigs   = () => scheduleSave(CONFIGS_FILE,   () => CONFIGS_DB);
const saveModStates = () => scheduleSave(MOD_STATES_FILE,() => MOD_STATES);

// Flush đồng bộ khi tắt server
function flushAllSync() {
  try { fs.writeFileSync(DB_FILE,         JSON.stringify(KEYS_DB,    null, 2)); } catch {}
  try { fs.writeFileSync(MATCHES_FILE,    JSON.stringify(MATCHES_DB, null, 2)); } catch {}
  try { fs.writeFileSync(REPLAYS_FILE,    JSON.stringify(REPLAYS_DB, null, 2)); } catch {}
  try { fs.writeFileSync(CONFIGS_FILE,    JSON.stringify(CONFIGS_DB, null, 2)); } catch {}
  try { fs.writeFileSync(MOD_STATES_FILE, JSON.stringify(MOD_STATES, null, 2)); } catch {}
}

/* ---------------------------------------------------------------------
 * 4. TIỆN ÍCH
 * ------------------------------------------------------------------- */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a), bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

// HWID ổn định hơn: KHÔNG dùng req.ip (thay đổi theo mạng)
// Dùng: User-Agent + Accept-Language + sec-ch-ua (nếu có)
function getHWID(req) {
  const raw = [
    req.headers['user-agent'] || '',
    req.headers['accept-language'] || '',
    req.headers['sec-ch-ua'] || '',
    req.headers['x-device-id'] || '', // client có thể gửi riêng
  ].join('|');
  return crypto.createHash('sha256').update(raw).digest('hex').substring(0, 32);
}

function cleanExpiredKeys() {
  const now = Date.now();
  const before = KEYS_DB.keys.length;
  KEYS_DB.keys = KEYS_DB.keys.filter(k => !k.expiresAt || new Date(k.expiresAt).getTime() > now);
  if (KEYS_DB.keys.length !== before) { saveDB(); log('info', 'cleanExpired', { removed: before - KEYS_DB.keys.length }); }
}
setInterval(cleanExpiredKeys, 60 * 60 * 1000).unref();

// Cleanup mod state không dùng quá 30 ngày
function cleanStaleModStates() {
  const cutoff = Date.now() - 30 * 86400000;
  let n = 0;
  for (const id of Object.keys(MOD_STATES.states)) {
    if ((MOD_STATES.states[id].lastUpdate || 0) < cutoff) { delete MOD_STATES.states[id]; n++; }
  }
  if (n) { saveModStates(); log('info', 'cleanModStates', { removed: n }); }
}
setInterval(cleanStaleModStates, 24 * 60 * 60 * 1000).unref();

function normalizeICCID(raw) { if (!raw) return null; const s = String(raw).replace(/[\s-]/g, ''); return /^\d{19,20}$/.test(s) ? s : null; }
function normalizeMEID(raw)  { if (!raw) return null; const s = String(raw).replace(/[\s:-]/g, '').toUpperCase(); if (/^[0-9A-F]{14}$/.test(s)) return s; if (/^\d{18}$/.test(s)) return s; return null; }
function makeDeviceId(iccid, meid) { if (!iccid || !meid) return null; return crypto.createHash('sha256').update(iccid + '|' + meid).digest('hex').substring(0, 20).toUpperCase(); }
function findKeyByDevice(iccid, meid, excludeKey) { return KEYS_DB.keys.find(k => k.key !== excludeKey && k.iccid === iccid && k.meid === meid); }

function findValidKey(keyRaw) {
  if (!keyRaw) return { error: { code: 400, msg: 'Thiếu key' } };
  const key = String(keyRaw).trim().toUpperCase();
  if (key.length < 8 || key.length > 64) return { error: { code: 400, msg: 'Key không hợp lệ' } };
  const found = KEYS_DB.keys.find(k => k.key === key);
  if (!found) return { error: { code: 404, msg: 'Key không tồn tại' } };
  if (found.expiresAt && Date.now() > new Date(found.expiresAt).getTime()) return { error: { code: 403, msg: 'Key đã hết hạn' } };
  return { found };
}

function generateKeyString(prefix = 'ASTRA', plan = 'VIP', length = 8) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = '';
  for (let i = 0; i < length; i++) s += chars[crypto.randomInt(0, chars.length)];
  return `${prefix}-${plan}-${s}`;
}

/* ---------------------------------------------------------------------
 * 5. MOD STATE
 * ------------------------------------------------------------------- */
function getModState(deviceId) {
  if (!MOD_STATES.states[deviceId]) {
    MOD_STATES.states[deviceId] = {
      aimbot: false, wallhack: false, speed: false, antiban: false,
      fly: false, norecoil: false, magicbullet: false,
      configs: {}, lastUpdate: Date.now()
    };
  }
  return MOD_STATES.states[deviceId];
}

/* ---------------------------------------------------------------------
 * 6. RATE LIMIT — key riêng theo key/device, không chỉ IP
 * ------------------------------------------------------------------- */
const keyGeneratorByKey = (req) => {
  const k = (req.body && req.body.key) || '';
  return String(k).toUpperCase().slice(0, 64) || req.ip;
};

const keyLimiter     = rateLimit({ windowMs: 60_000, max: 15,  standardHeaders: true, legacyHeaders: false, keyGenerator: keyGeneratorByKey, message: { ok: false, msg: 'Quá nhiều lần thử' } });
const injectLimiter  = rateLimit({ windowMs: 60_000, max: 30,  standardHeaders: true, legacyHeaders: false, keyGenerator: keyGeneratorByKey, message: { ok: false, msg: 'Quá nhiều inject' } });
const aimlockLimiter = rateLimit({ windowMs: 1_000,  max: 60,  standardHeaders: true, legacyHeaders: false, keyGenerator: keyGeneratorByKey, message: { ok: false, msg: 'Aimlock quá nhanh' } });
const globalLimiter  = rateLimit({ windowMs: 60_000, max: 600, standardHeaders: true, legacyHeaders: false, message: { ok: false, msg: 'Server đang tải cao' } });

app.use(globalLimiter);

/* ---------------------------------------------------------------------
 * 7. MIDDLEWARE
 * ------------------------------------------------------------------- */
function requireBoundDevice(req, res, next) {
  const { found, error } = findValidKey(req.body && req.body.key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  if (!found.iccid || !found.meid) return res.status(403).json({ ok: false, msg: 'Chưa đăng ký thiết bị. Dùng /api/register-device.' });
  req.boundKey = found;
  next();
}

function requireAdmin(req, res, next) {
  const provided = (req.body && req.body.adminSecret) || req.headers['x-admin-secret'] || '';
  if (!safeEqual(provided, SECRET)) {
    log('warn', 'admin_denied', { ip: req.ip, audit: true });
    return res.status(403).json({ ok: false, msg: 'Không có quyền' });
  }
  next();
}

/* ---------------------------------------------------------------------
 * 8. CONSTANTS
 * ------------------------------------------------------------------- */
const MOD_PLAN_REQUIRED = { aimbot: 'VIP', wallhack: 'PRO', speed: 'FREE', antiban: 'PRO', fly: 'VIP', norecoil: 'PRO', magicbullet: 'VIP' };
const PLAN_RANK = { FREE: 0, PRO: 1, VIP: 2 };
const SUPPORTED_GAMES = ['com.garena.game.kgvn', 'com.garena.game.lienquan', 'com.tencent.ig', 'com.dts.freefireth'];

/* ---------------------------------------------------------------------
 * 9. KEY / DEVICE ROUTES
 * ------------------------------------------------------------------- */
app.post('/api/check-key', keyLimiter, (req, res) => {
  const { found, error } = findValidKey(req.body && req.body.key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  if (!found.used) {
    found.used = true;
    found.expiresAt = new Date(Date.now() + found.durationDays * 86400000).toISOString();
    saveDB();
    log('info', 'key_activated', { key: found.key, plan: found.plan, audit: true });
  }
  return res.json({
    ok: true, msg: 'OK',
    expire: new Date(found.expiresAt).getTime(), plan: found.plan,
    isDeviceRegistered: !!(found.iccid && found.meid),
    deviceId: found.iccid ? makeDeviceId(found.iccid, found.meid) : null,
    deviceName: found.deviceName || null,
    hardLock: !!found.hardLock,
    changeCount: found.changeCount || 0, maxChanges: found.maxChanges,
    remainChanges: found.hardLock ? 0 : Math.max(0, (found.maxChanges || 0) - (found.changeCount || 0))
  });
});

app.post('/api/register-device', (req, res) => {
  const { key, iccid, meid, deviceName, hwid } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  const cleanICCID = normalizeICCID(iccid), cleanMEID = normalizeMEID(meid);
  if (!cleanICCID) return res.status(400).json({ ok: false, msg: 'ICCID không hợp lệ' });
  if (!cleanMEID)  return res.status(400).json({ ok: false, msg: 'MEID không hợp lệ' });

  const deviceId = makeDeviceId(cleanICCID, cleanMEID);
  const nowIso = new Date().toISOString();

  if (found.iccid && found.meid) {
    if (found.iccid === cleanICCID && found.meid === cleanMEID) {
      if (deviceName) { found.deviceName = String(deviceName).substring(0, 50); saveDB(); }
      return res.json({ ok: true, msg: 'Đã liên kết đúng', deviceId, deviceName: found.deviceName || 'iPhone', registeredAt: found.registeredAt, hardLock: !!found.hardLock, changeCount: found.changeCount || 0, maxChanges: found.maxChanges });
    }
    if (found.hardLock) return res.status(423).json({ ok: false, msg: '🔒 Đã KHÓA CỨNG thiết bị khác', linkedDeviceId: makeDeviceId(found.iccid, found.meid), hardLock: true });
    return res.status(403).json({ ok: false, msg: 'Đã liên kết thiết bị khác. Dùng /api/change-device', linkedDeviceId: makeDeviceId(found.iccid, found.meid) });
  }

  const dup = findKeyByDevice(cleanICCID, cleanMEID, found.key);
  if (dup) return res.status(409).json({ ok: false, msg: 'Thiết bị đã liên kết key khác', conflictKeyPlan: dup.plan });

  found.iccid = cleanICCID; found.meid = cleanMEID;
  found.deviceName = (deviceName || 'iPhone').substring(0, 50);
  found.hwid = hwid || getHWID(req);
  found.registeredAt = nowIso;
  found.history.push({ action: 'REGISTER', iccid: cleanICCID, meid: cleanMEID, hardLock: !!found.hardLock, at: nowIso });
  if (found.history.length > 100) found.history = found.history.slice(-100);
  saveDB();
  log('info', 'device_registered', { key: found.key, deviceId, audit: true });

  return res.json({ ok: true, msg: found.hardLock ? 'Đăng ký OK (KHÓA CỨNG)' : 'Đăng ký OK', deviceId, deviceName: found.deviceName, registeredAt: found.registeredAt, hardLock: !!found.hardLock, changeCount: 0, maxChanges: found.maxChanges });
});

app.post('/api/device-info', (req, res) => {
  const { found, error } = findValidKey(req.body && req.body.key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  if (!found.iccid) return res.json({ ok: true, bound: false, hardLock: !!found.hardLock, msg: 'Chưa liên kết' });
  return res.json({
    ok: true, bound: true,
    deviceId: makeDeviceId(found.iccid, found.meid),
    deviceName: found.deviceName,
    iccidMasked: found.iccid.slice(0, 4) + '****' + found.iccid.slice(-4),
    meidMasked: found.meid.slice(0, 4) + '****' + found.meid.slice(-4),
    registeredAt: found.registeredAt,
    hardLock: !!found.hardLock,
    changeCount: found.changeCount || 0, maxChanges: found.maxChanges,
    remainChanges: found.hardLock ? 0 : Math.max(0, found.maxChanges - (found.changeCount || 0))
  });
});

app.post('/api/change-device', (req, res) => {
  const { key, iccid, meid, deviceName, reason } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  if (!found.iccid) return res.status(400).json({ ok: false, msg: 'Chưa đăng ký thiết bị' });
  if (found.hardLock) return res.status(423).json({ ok: false, msg: '🔒 KHÓA CỨNG. Liên hệ admin.', hardLock: true, deviceId: makeDeviceId(found.iccid, found.meid) });

  const cleanICCID = normalizeICCID(iccid), cleanMEID = normalizeMEID(meid);
  if (!cleanICCID || !cleanMEID) return res.status(400).json({ ok: false, msg: 'ICCID/MEID không hợp lệ' });
  if (found.iccid === cleanICCID && found.meid === cleanMEID) return res.json({ ok: true, msg: 'Trùng thiết bị hiện tại', deviceId: makeDeviceId(cleanICCID, cleanMEID) });

  found.changeCount = found.changeCount || 0;
  if (found.changeCount >= found.maxChanges) return res.status(429).json({ ok: false, msg: `Đã đổi tối đa (${found.maxChanges} lần)`, changeCount: found.changeCount, maxChanges: found.maxChanges });

  const dup = findKeyByDevice(cleanICCID, cleanMEID, found.key);
  if (dup) return res.status(409).json({ ok: false, msg: 'Thiết bị đã liên kết key khác' });

  const nowIso = new Date().toISOString();
  const oldDeviceId = makeDeviceId(found.iccid, found.meid);
  found.history.push({ action: 'CHANGE', from: { iccid: found.iccid, meid: found.meid }, to: { iccid: cleanICCID, meid: cleanMEID }, reason: (reason || '').substring(0, 200), at: nowIso });
  if (found.history.length > 100) found.history = found.history.slice(-100);
  found.iccid = cleanICCID; found.meid = cleanMEID;
  found.deviceName = (deviceName || found.deviceName || 'iPhone').substring(0, 50);
  found.changeCount += 1;
  saveDB();
  log('info', 'device_changed', { key: found.key, oldDeviceId, newDeviceId: makeDeviceId(cleanICCID, cleanMEID), audit: true });

  return res.json({ ok: true, msg: 'Đổi OK', oldDeviceId, newDeviceId: makeDeviceId(cleanICCID, cleanMEID), changeCount: found.changeCount, maxChanges: found.maxChanges, remainChanges: found.maxChanges - found.changeCount, deviceName: found.deviceName });
});

app.post('/api/unbind', requireAdmin, (req, res) => {
  const { key, resetHardLock } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  if (!found.iccid) return res.json({ ok: true, msg: 'Chưa liên kết' });
  const oldDeviceId = makeDeviceId(found.iccid, found.meid);
  const nowIso = new Date().toISOString();
  const wasHardLock = !!found.hardLock;
  found.history.push({ action: 'UNBIND', iccid: found.iccid, meid: found.meid, hardLock: wasHardLock, at: nowIso });
  found.iccid = null; found.meid = null; found.deviceName = null; found.registeredAt = null; found.changeCount = 0;
  if (resetHardLock === true) { found.hardLock = false; found.history.push({ action: 'RESET_HARDLOCK', at: nowIso }); }
  if (found.history.length > 100) found.history = found.history.slice(-100);
  saveDB();
  log('info', 'unbind', { ip: req.ip, key: found.key, wasHardLock, audit: true });
  return res.json({ ok: true, msg: 'Đã unbind', oldDeviceId, wasHardLock, hardLock: !!found.hardLock });
});

/* ---------------------------------------------------------------------
 * 10. ADMIN ROUTES
 * ------------------------------------------------------------------- */
app.post('/api/admin/set-hardlock', requireAdmin, (req, res) => {
  const { key, hardLock } = req.body || {};
  if (typeof hardLock !== 'boolean') return res.status(400).json({ ok: false, msg: 'hardLock phải true/false' });
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  const old = !!found.hardLock;
  found.hardLock = hardLock;
  found.history.push({ action: 'SET_HARDLOCK', from: old, to: hardLock, at: new Date().toISOString() });
  if (found.history.length > 100) found.history = found.history.slice(-100);
  saveDB();
  log('info', 'set_hardlock', { ip: req.ip, key: found.key, old, new: hardLock, audit: true });
  return res.json({ ok: true, msg: `Đã ${hardLock ? 'BẬT' : 'TẮT'}`, old, hardLock: found.hardLock });
});

app.post('/api/admin/reset-changes', requireAdmin, (req, res) => {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  found.changeCount = 0;
  found.history.push({ action: 'RESET_CHANGES', at: new Date().toISOString() });
  if (found.history.length > 100) found.history = found.history.slice(-100);
  saveDB();
  return res.json({ ok: true, msg: 'Đã reset' });
});

app.post('/api/admin/list-keys', requireAdmin, (req, res) => {
  const { filter } = req.body || {};
  let keys = KEYS_DB.keys.map(k => ({
    key: k.key, plan: k.plan, used: k.used, hardLock: !!k.hardLock,
    bound: !!(k.iccid && k.meid), deviceName: k.deviceName,
    deviceId: k.iccid ? makeDeviceId(k.iccid, k.meid) : null,
    expiresAt: k.expiresAt,
    remainDays: k.expiresAt ? Math.max(0, Math.ceil((new Date(k.expiresAt).getTime() - Date.now()) / 86400000)) : null,
    changeCount: k.changeCount || 0, maxChanges: k.maxChanges,
    registeredAt: k.registeredAt
  }));
  if (filter === 'active')   keys = keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() > Date.now());
  if (filter === 'expired')  keys = keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() <= Date.now());
  if (filter === 'unbound')  keys = keys.filter(k => !k.bound);
  if (filter === 'bound')    keys = keys.filter(k => k.bound);
  if (filter === 'hardlock') keys = keys.filter(k => k.hardLock);
  res.json({ ok: true, total: keys.length, keys });
});

app.post('/api/admin/gen-keys', requireAdmin, (req, res) => {
  const { count = 1, plan = 'VIP', durationDays = 30, hardLock = true, maxChanges = 0, prefix = 'ASTRA' } = req.body || {};
  if (count < 1 || count > 500) return res.status(400).json({ ok: false, msg: 'count 1-500' });
  if (!['VIP', 'PRO', 'FREE', 'CUSTOM'].includes(plan)) return res.status(400).json({ ok: false, msg: 'plan sai' });
  const newKeys = [];
  let attempts = 0;
  while (newKeys.length < count && attempts < count * 10) {
    attempts++;
    const keyStr = generateKeyString(prefix, plan);
    if (KEYS_DB.keys.find(k => k.key === keyStr)) continue;
    newKeys.push({
      key: keyStr, plan, durationDays: parseInt(durationDays) || 30,
      used: false, hwid: null, iccid: null, meid: null, deviceName: null,
      expiresAt: null, changeCount: 0, maxChanges: hardLock ? 0 : (parseInt(maxChanges) || 3),
      hardLock: !!hardLock, registeredAt: null, history: [],
      createdAt: new Date().toISOString()
    });
  }
  KEYS_DB.keys.push(...newKeys);
  saveDB();
  log('info', 'gen_keys', { ip: req.ip, count: newKeys.length, plan, audit: true });
  return res.json({ ok: true, msg: `Tạo ${newKeys.length} key`, count: newKeys.length, keys: newKeys.map(k => k.key) });
});

app.post('/api/admin/delete-keys', requireAdmin, (req, res) => {
  const { keys = [] } = req.body || {};
  if (!Array.isArray(keys) || !keys.length) return res.status(400).json({ ok: false, msg: 'Cần mảng "keys"' });
  const set = new Set(keys);
  const removed = [];
  KEYS_DB.keys = KEYS_DB.keys.filter(k => { if (set.has(k.key)) { removed.push(k.key); return false; } return true; });
  saveDB();
  log('info', 'delete_keys', { ip: req.ip, count: removed.length, audit: true });
  return res.json({ ok: true, msg: `Xóa ${removed.length} key`, removed, remain: KEYS_DB.keys.length });
});

app.post('/api/admin/stats', requireAdmin, (req, res) => {
  const now = Date.now();
  const total = KEYS_DB.keys.length;
  const active = KEYS_DB.keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() > now).length;
  const expired = KEYS_DB.keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() <= now).length;
  const unused = KEYS_DB.keys.filter(k => !k.used).length;
  const bound = KEYS_DB.keys.filter(k => k.iccid && k.meid).length;
  const hardLocked = KEYS_DB.keys.filter(k => k.hardLock).length;
  const byPlan = {};
  KEYS_DB.keys.forEach(k => byPlan[k.plan] = (byPlan[k.plan] || 0) + 1);
  res.json({ ok: true, total, active, expired, unused, bound, hardLocked, byPlan, uptime: Math.floor(process.uptime()), totalMatches: MATCHES_DB.matches.length, totalReplays: REPLAYS_DB.replays.length, mem: process.memoryUsage().rss });
});

app.post('/api/admin/backup', requireAdmin, (req, res) => {
  const backup = { timestamp: new Date().toISOString(), version: '4.0.0', keys: KEYS_DB, matches: MATCHES_DB, replays: REPLAYS_DB, configs: CONFIGS_DB, modStates: MOD_STATES };
  log('info', 'backup', { ip: req.ip, audit: true });
  return res.json({ ok: true, backup });
});

app.post('/api/admin/restore', requireAdmin, (req, res) => {
  const { backup } = req.body || {};
  if (!backup || !backup.keys) return res.status(400).json({ ok: false, msg: 'Backup không hợp lệ' });
  if (backup.keys)      { KEYS_DB = backup.keys; saveDB(); }
  if (backup.matches)   { MATCHES_DB = backup.matches; saveMatches(); }
  if (backup.replays)   { REPLAYS_DB = backup.replays; saveReplays(); }
  if (backup.configs)   { CONFIGS_DB = backup.configs; saveConfigs(); }
  if (backup.modStates) { MOD_STATES = backup.modStates; saveModStates(); }
  log('info', 'restore', { ip: req.ip, audit: true });
  return res.json({ ok: true, msg: 'Đã restore' });
});

/* ---------------------------------------------------------------------
 * 11. MOD STATE ROUTES
 * ------------------------------------------------------------------- */
app.post('/api/mod/toggle', requireBoundDevice, (req, res) => {
  const { modId, enabled, config } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);

  if (!MOD_PLAN_REQUIRED[modId]) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại' });

  const userRank = PLAN_RANK[found.plan] ?? 0;
  const requiredRank = PLAN_RANK[MOD_PLAN_REQUIRED[modId]] ?? 0;
  if (userRank < requiredRank) return res.status(403).json({ ok: false, msg: `Gói ${found.plan} cần ${MOD_PLAN_REQUIRED[modId]}` });

  const state = getModState(deviceId);
  state[modId] = !!enabled;
  if (config) state.configs[modId] = config;
  state.lastUpdate = Date.now();
  saveModStates();

  log('info', 'mod_toggle', { deviceId, modId, enabled: !!enabled });

  return res.json({ ok: true, msg: `${enabled ? 'BẬT' : 'TẮT'} ${modId}`, modId, enabled: !!enabled, config: state.configs[modId] || null });
});

app.post('/api/mod/status', requireBoundDevice, (req, res) => {
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);
  return res.json({ ok: true, state });
});

app.post('/api/mod/config', requireBoundDevice, (req, res) => {
  const { modId, config } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  if (!MOD_PLAN_REQUIRED[modId]) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại' });
  const state = getModState(deviceId);
  state.configs[modId] = config || {};
  state.lastUpdate = Date.now();
  saveModStates();
  return res.json({ ok: true, msg: 'Đã cập nhật config', config: state.configs[modId] });
});

/* ---------------------------------------------------------------------
 * 12. INJECT — thêm nonce chống replay
 * ------------------------------------------------------------------- */
const usedNonces = new Map(); // sid -> timestamp
setInterval(() => {
  const cutoff = Date.now() - 10 * 60_000;
  for (const [sid, ts] of usedNonces) if (ts < cutoff) usedNonces.delete(sid);
}, 60_000).unref();

app.post('/api/inject', injectLimiter, requireBoundDevice, (req, res) => {
  const { game, timestamp } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  if (timestamp && Math.abs(Date.now() - timestamp) > 60_000) return res.status(400).json({ ok: false, msg: 'Request hết hạn' });
  if (!SUPPORTED_GAMES.includes(game)) return res.status(400).json({ ok: false, msg: 'Game không hỗ trợ' });

  const activeMods = Object.keys(MOD_PLAN_REQUIRED).filter(m => state[m] === true);
  if (!activeMods.length) return res.status(400).json({ ok: false, msg: 'Chưa bật mod nào. Bật ít nhất 1 mod trước khi inject.' });

  const userRank = PLAN_RANK[found.plan] ?? 0;
  const invalidMods = activeMods.filter(m => { const need = MOD_PLAN_REQUIRED[m]; return need && userRank < PLAN_RANK[need]; });
  if (invalidMods.length) return res.status(403).json({ ok: false, msg: `Gói ${found.plan} không dùng: ${invalidMods.join(', ')}`, invalidMods });

  const config = {};
  activeMods.forEach(m => { config[m] = state.configs[m] || {}; });

  const sid = crypto.randomBytes(16).toString('hex');
  const ts = Date.now();
  const sig = crypto.createHmac('sha256', SECRET)
    .update(JSON.stringify({ game, mods: activeMods, config, sid, ts, deviceId }))
    .digest('hex').substring(0, 16);

  usedNonces.set(sid, ts);

  const payload = { sid, game, mods: activeMods, config, deviceId, plan: found.plan, ts, sig };
  const payloadBase64 = Buffer.from(JSON.stringify(payload)).toString('base64');

  log('info', 'inject', { deviceId, game, mods: activeMods });

  return res.json({ ok: true, msg: `Inject OK (${activeMods.length} mods)`, payloadBase64, sid, mods: activeMods, config, deviceId, expiresIn: 300 });
});

/* ---------------------------------------------------------------------
 * 13. AIMLOCK
 * ------------------------------------------------------------------- */
app.post('/api/aimlock', aimlockLimiter, requireBoundDevice, (req, res) => {
  const { touchX, touchY, targets = [] } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  if (touchX === undefined || touchY === undefined) return res.status(400).json({ ok: false, msg: 'Thiếu touchX/Y' });

  if (!state.aimbot) return res.json({ ok: true, active: false, msg: 'Aimbot tắt', processed: { x: touchX, y: touchY } });
  if (!Array.isArray(targets) || !targets.length) return res.json({ ok: true, active: true, noTarget: true, processed: { x: touchX, y: touchY } });

  const cfg = state.configs.aimbot || {};
  const fov = Math.min(1000, Math.max(10, cfg.fov || 200));
  const smooth = Math.min(1, Math.max(0, (cfg.smooth || 50) / 100));
  const bone = ['head', 'chest', 'body'].includes(cfg.bone) ? cfg.bone : 'chest';

  const cx = 540, cy = 1200;
  let best = null, bestDist = Infinity;
  targets.slice(0, 50).forEach(t => {
    if (typeof t.x !== 'number' || typeof t.y !== 'number') return;
    const d = Math.hypot(t.x - cx, t.y - cy);
    if (d < bestDist && d < fov) { bestDist = d; best = t; }
  });

  if (!best) return res.json({ ok: true, active: true, noTarget: true, processed: { x: touchX, y: touchY } });

  const boneY = { head: best.y - 20, chest: best.y, body: best.y + 30 }[bone] || best.y;
  const finalX = touchX + (best.x - touchX) * (1 - smooth * 0.5);
  const finalY = touchY + (boneY - touchY) * (1 - smooth * 0.5);

  return res.json({
    ok: true, active: true,
    original: { x: touchX, y: touchY },
    processed: { x: Math.round(finalX), y: Math.round(finalY) },
    target: { x: Math.round(best.x), y: Math.round(best.y), distance: Math.round(bestDist), bone },
    config: { fov, smooth: smooth * 100, bone }
  });
});

/* ---------------------------------------------------------------------
 * 14. SPEED / ANTIBAN
 * ------------------------------------------------------------------- */
app.post('/api/speed', requireBoundDevice, (req, res) => {
  const { deltaTime, baseSpeed } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  if (!state.speed) return res.json({ ok: true, active: false, speed: baseSpeed || 1 });

  const cfg = state.configs.speed || {};
  const multiplier = Math.min(5, Math.max(1, cfg.multiplier || 1.5));
  return res.json({ ok: true, active: true, baseSpeed: baseSpeed || 1, multiplier, speed: (baseSpeed || 1) * multiplier });
});

app.post('/api/antiban/check', requireBoundDevice, (req, res) => {
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  if (!state.antiban) return res.json({ ok: true, active: false, level: 'off' });

  const cfg = state.configs.antiban || {};
  return res.json({
    ok: true, active: true,
    level: cfg.level || 'medium',
    features: { spoofMAC: cfg.spoofMAC !== false, hideRoot: cfg.hideRoot !== false, cleanMemory: true },
    timestamp: Date.now()
  });
});

/* ---------------------------------------------------------------------
 * 15. MATCH / LEADERBOARD
 * ------------------------------------------------------------------- */
app.post('/api/match/save', requireBoundDevice, (req, res) => {
  const { game, result, kills, deaths, assists, duration, mods, sessionId } = req.body || {};
  const found = req.boundKey;
  if (!game || !result) return res.status(400).json({ ok: false, msg: 'Thiếu game/result' });
  const match = {
    id: 'M-' + crypto.randomBytes(8).toString('hex'),
    deviceId: makeDeviceId(found.iccid, found.meid),
    deviceName: found.deviceName, plan: found.plan, game, result,
    kills: parseInt(kills) || 0, deaths: parseInt(deaths) || 0, assists: parseInt(assists) || 0,
    duration: parseInt(duration) || 0, mods: Array.isArray(mods) ? mods.slice(0, 20) : [], sessionId: sessionId || null,
    timestamp: Date.now(), date: new Date().toISOString()
  };
  MATCHES_DB.matches.unshift(match);
  if (MATCHES_DB.matches.length > 10000) MATCHES_DB.matches.length = 10000;
  saveMatches();
  return res.json({ ok: true, msg: 'Đã lưu match', matchId: match.id, match });
});

app.post('/api/match/history', (req, res) => {
  const { key, limit = 50 } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  const deviceId = found.iccid ? makeDeviceId(found.iccid, found.meid) : null;
  const lim = Math.min(200, Math.max(1, parseInt(limit) || 50));
  const matches = MATCHES_DB.matches.filter(m => m.deviceId === deviceId).slice(0, lim);
  return res.json({ ok: true, total: matches.length, matches });
});

app.post('/api/leaderboard', (req, res) => {
  const { game, metric = 'kills', period = 'all', limit = 20 } = req.body || {};
  const now = Date.now();
  const periods = { day: 86400000, week: 7 * 86400000, month: 30 * 86400000, all: Infinity };
  const cutoff = now - (periods[period] || Infinity);
  let matches = MATCHES_DB.matches.filter(m => m.timestamp >= cutoff);
  if (game) matches = matches.filter(m => m.game === game);
  const byDevice = {};
  matches.forEach(m => {
    if (!byDevice[m.deviceId]) byDevice[m.deviceId] = { deviceId: m.deviceId, deviceName: m.deviceName, plan: m.plan, kills: 0, deaths: 0, wins: 0, matches: 0 };
    byDevice[m.deviceId].kills += m.kills;
    byDevice[m.deviceId].deaths += m.deaths;
    byDevice[m.deviceId].wins += m.result === 'win' ? 1 : 0;
    byDevice[m.deviceId].matches += 1;
  });
  const sorted = Object.values(byDevice).sort((a, b) => b[metric] - a[metric]).slice(0, Math.min(100, parseInt(limit) || 20));
  return res.json({ ok: true, metric, period, total: sorted.length, leaderboard: sorted.map((d, i) => ({ rank: i + 1, ...d, kd: d.deaths > 0 ? (d.kills / d.deaths).toFixed(2) : d.kills })) });
});

/* ---------------------------------------------------------------------
 * 16. REPLAY
 * ------------------------------------------------------------------- */
app.post('/api/replay/save', requireBoundDevice, (req, res) => {
  const { matchId, events } = req.body || {};
  const found = req.boundKey;
  if (!matchId || !events) return res.status(400).json({ ok: false, msg: 'Thiếu matchId/events' });
  const replay = {
    id: 'R-' + crypto.randomBytes(8).toString('hex'),
    matchId, deviceId: makeDeviceId(found.iccid, found.meid),
    events: Array.isArray(events) ? events.slice(0, 1000) : [],
    timestamp: Date.now()
  };
  REPLAYS_DB.replays.unshift(replay);
  if (REPLAYS_DB.replays.length > 1000) REPLAYS_DB.replays.length = 1000;
  saveReplays();
  return res.json({ ok: true, msg: 'Đã lưu replay', replayId: replay.id });
});

app.post('/api/replay/get', (req, res) => {
  const { replayId, matchId } = req.body || {};
  let replay = null;
  if (replayId) replay = REPLAYS_DB.replays.find(r => r.id === replayId);
  if (matchId && !replay) replay = REPLAYS_DB.replays.find(r => r.matchId === matchId);
  if (!replay) return res.status(404).json({ ok: false, msg: 'Không tìm thấy' });
  return res.json({ ok: true, replay });
});

app.post('/api/replay/list', (req, res) => {
  const { key, limit = 20 } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  const deviceId = found.iccid ? makeDeviceId(found.iccid, found.meid) : null;
  const lim = Math.min(100, Math.max(1, parseInt(limit) || 20));
  const replays = REPLAYS_DB.replays.filter(r => r.deviceId === deviceId).slice(0, lim).map(r => ({ id: r.id, matchId: r.matchId, timestamp: r.timestamp, eventCount: r.events.length }));
  return res.json({ ok: true, total: replays.length, replays });
});

/* ---------------------------------------------------------------------
 * 17. CONFIG SYNC
 * ------------------------------------------------------------------- */
app.post('/api/config/save', requireBoundDevice, (req, res) => {
  const { config } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  if (!config || typeof config !== 'object') return res.status(400).json({ ok: false, msg: 'Thiếu config' });
  CONFIGS_DB.configs[deviceId] = { config, updatedAt: Date.now() };
  saveConfigs();
  return res.json({ ok: true, msg: 'Đã lưu config' });
});

app.post('/api/config/load', (req, res) => {
  const { found, error } = findValidKey(req.body && req.body.key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  const deviceId = found.iccid ? makeDeviceId(found.iccid, found.meid) : null;
  const entry = CONFIGS_DB.configs[deviceId];
  if (!entry) return res.json({ ok: true, config: null, msg: 'Chưa có config' });
  return res.json({ ok: true, config: entry.config, updatedAt: entry.updatedAt });
});

/* ---------------------------------------------------------------------
 * 18. HEALTH / STATUS
 * ------------------------------------------------------------------- */
app.get('/api/status', (req, res) => {
  res.json({
    online: true, version: '4.0.0-ASTRA',
    totalKeys: KEYS_DB.keys.length,
    hardLockedKeys: KEYS_DB.keys.filter(k => k.hardLock).length,
    totalMatches: MATCHES_DB.matches.length,
    totalReplays: REPLAYS_DB.replays.length,
    activeModStates: Object.keys(MOD_STATES.states).length,
    uptime: Math.floor(process.uptime()),
    supportedGames: SUPPORTED_GAMES,
    modRegistry: MOD_PLAN_REQUIRED,
    serverTime: new Date().toISOString()
  });
});

// Health check riêng cho load balancer
app.get('/healthz', (req, res) => res.json({ ok: true, uptime: process.uptime() }));

/* ---------------------------------------------------------------------
 * 19. ERROR HANDLER — không leak stack trace
 * ------------------------------------------------------------------- */
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.too.large') return res.status(413).json({ ok: false, msg: 'Payload quá lớn' });
  log('error', 'unhandled', { id: req.id, err: err && err.message });
  if (res.headersSent) return next(err);
  res.status(500).json({ ok: false, msg: 'Lỗi server' });
});

app.use((req, res) => res.status(404).json({ ok: false, msg: 'Not found' }));

/* ---------------------------------------------------------------------
 * 20. START + GRACEFUL SHUTDOWN
 * ------------------------------------------------------------------- */
const server = app.listen(PORT, '0.0.0.0', () => {
  log('info', 'server_start', {
    version: '4.0.0', port: PORT,
    keys: KEYS_DB.keys.length, matches: MATCHES_DB.matches.length, replays: REPLAYS_DB.replays.length,
    env: NODE_ENV,
    adminSecretDefault: SECRET === 'ASTRA_DEV_ONLY_SECRET'
  });
  console.log('==================================================');
  console.log(`  🚀 ASTRA Server v4.0 (${NODE_ENV})`);
  console.log(`  🔑 Keys: ${KEYS_DB.keys.length} | 🎮 Matches: ${MATCHES_DB.matches.length}`);
  console.log(`  🎮 Games: ${SUPPORTED_GAMES.length} | Mods: ${Object.keys(MOD_PLAN_REQUIRED).length}`);
  console.log(`  🛡️  Admin: ${SECRET === 'ASTRA_DEV_ONLY_SECRET' ? '⚠️  DEV MODE' : '✓'}`);
  console.log('==================================================');
});

function shutdown(signal) {
  log('info', 'shutdown', { signal });
  server.close(() => {
    flushAllSync();
    log('info', 'shutdown_done');
    process.exit(0);
  });
  setTimeout(() => { flushAllSync(); process.exit(1); }, 10_000).unref();
}
process.on('SIGINT',  () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('uncaughtException',  (e) => { log('error', 'uncaughtException',  { err: e.message, stack: e.stack }); flushAllSync(); process.exit(1); });
process.on('unhandledRejection', (e) => { log('error', 'unhandledRejection', { err: String(e) }); });
