const express = require('express');
const crypto  = require('crypto');
const cors    = require('cors');
const fs      = require('fs');
const path    = require('path');
const rateLimit = require('express-rate-limit');

const app  = express();
const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'ASTRA_ADMIN_SECRET_CHANGE_ME';

app.use(cors());
app.use(express.json({ limit: '5mb' }));

/* =====================================================================
 * 1. DATABASE
 * ===================================================================== */
const DB_FILE         = path.join(__dirname, 'keys.json');
const MATCHES_FILE    = path.join(__dirname, 'matches.json');
const REPLAYS_FILE    = path.join(__dirname, 'replays.json');
const CONFIGS_FILE    = path.join(__dirname, 'configs.json');
const MOD_STATES_FILE = path.join(__dirname, 'mod_states.json');

const DEFAULT_KEYS = [
  { key: "ASTRA-VIP-8888",  plan: "VIP",  durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: true,  registeredAt: null, history: [] },
  { key: "ASTRA-VIP-9999",  plan: "VIP",  durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: true,  registeredAt: null, history: [] },
  { key: "ASTRA-PRO-1111",  plan: "PRO",  durationDays: 14, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: false, registeredAt: null, history: [] },
  { key: "ASTRA-FREE-0000", plan: "FREE", durationDays: 3,  used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 1, hardLock: true,  registeredAt: null, history: [] }
];

function loadJSON(file, fallback) {
  try {
    if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf-8'));
  } catch (e) { console.error('[DB] Load error:', file, e.message); }
  return fallback;
}
function saveJSON(file, data) {
  try { fs.writeFileSync(file, JSON.stringify(data, null, 2), 'utf-8'); }
  catch (e) { console.error('[DB] Save error:', file, e.message); }
}

let KEYS_DB    = loadJSON(DB_FILE, { keys: JSON.parse(JSON.stringify(DEFAULT_KEYS)) });
let MATCHES_DB = loadJSON(MATCHES_FILE, { matches: [] });
let REPLAYS_DB = loadJSON(REPLAYS_FILE, { replays: [] });
let CONFIGS_DB = loadJSON(CONFIGS_FILE, { configs: {} });
let MOD_STATES = loadJSON(MOD_STATES_FILE, { states: {} });

if (!KEYS_DB.keys) KEYS_DB = { keys: JSON.parse(JSON.stringify(DEFAULT_KEYS)) };
KEYS_DB.keys.forEach(k => {
  if (typeof k.hardLock === 'undefined') k.hardLock = false;
  if (typeof k.changeCount === 'undefined') k.changeCount = 0;
  if (typeof k.maxChanges === 'undefined') k.maxChanges = 3;
  if (!Array.isArray(k.history)) k.history = [];
});

function saveDB()        { saveJSON(DB_FILE, KEYS_DB); }
function saveMatches()   { saveJSON(MATCHES_FILE, MATCHES_DB); }
function saveReplays()   { saveJSON(REPLAYS_FILE, REPLAYS_DB); }
function saveConfigs()   { saveJSON(CONFIGS_FILE, CONFIGS_DB); }
function saveModStates() { saveJSON(MOD_STATES_FILE, MOD_STATES); }

/* =====================================================================
 * 2. TIỆN ÍCH
 * ===================================================================== */
function getHWID(req) {
  const raw = (req.headers['user-agent'] || '') + (req.ip || '') + (req.headers['accept-language'] || '');
  return crypto.createHash('sha256').update(raw).digest('hex').substring(0, 32);
}
function cleanExpiredKeys() {
  const now = Date.now();
  const before = KEYS_DB.keys.length;
  KEYS_DB.keys = KEYS_DB.keys.filter(k => !k.expiresAt || new Date(k.expiresAt).getTime() > now);
  if (KEYS_DB.keys.length !== before) saveDB();
}
setInterval(cleanExpiredKeys, 60 * 60 * 1000);

function normalizeICCID(raw) { if (!raw) return null; const s = String(raw).replace(/[\s-]/g, ''); return /^\d{19,20}$/.test(s) ? s : null; }
function normalizeMEID(raw)  { if (!raw) return null; const s = String(raw).replace(/[\s:-]/g, '').toUpperCase(); if (/^[0-9A-F]{14}$/.test(s)) return s; if (/^\d{18}$/.test(s)) return s; return null; }
function makeDeviceId(iccid, meid) { if (!iccid || !meid) return null; return crypto.createHash('sha256').update(iccid + '|' + meid).digest('hex').substring(0, 20).toUpperCase(); }
function findKeyByDevice(iccid, meid, excludeKey) { return KEYS_DB.keys.find(k => k.key !== excludeKey && k.iccid === iccid && k.meid === meid); }
function findValidKey(keyRaw) {
  if (!keyRaw) return { error: { code: 400, msg: 'Thiếu key' } };
  const key = String(keyRaw).trim().toUpperCase();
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
function auditLog(action, data) {
  try { fs.appendFileSync(path.join(__dirname, 'audit.log'), JSON.stringify({ t: new Date().toISOString(), action, ...data }) + '\n', 'utf-8'); }
  catch {}
}

/* =====================================================================
 * 3. MOD STATE MANAGER
 * ===================================================================== */
function getModState(deviceId) {
  if (!MOD_STATES.states[deviceId]) {
    MOD_STATES.states[deviceId] = {
      aimbot: false, wallhack: false, speed: false, antiban: false,
      fly: false, norecoil: false, magicbullet: false,
      configs: {},
      lastUpdate: Date.now()
    };
  }
  return MOD_STATES.states[deviceId];
}

/* =====================================================================
 * 4. RATE LIMIT
 * ===================================================================== */
const keyLimiter     = rateLimit({ windowMs: 60*1000, max: 15, message: { ok: false, msg: 'Quá nhiều lần thử' } });
const injectLimiter  = rateLimit({ windowMs: 60*1000, max: 30, message: { ok: false, msg: 'Quá nhiều inject' } });
const aimlockLimiter = rateLimit({ windowMs: 1000, max: 60, message: { ok: false, msg: 'Aimlock quá nhanh' } });

/* =====================================================================
 * 5. MIDDLEWARE
 * ===================================================================== */
function requireBoundDevice(req, res, next) {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  if (!found.iccid || !found.meid) return res.status(403).json({ ok: false, msg: 'Chưa đăng ký thiết bị. Dùng /api/register-device.' });
  req.boundKey = found;
  next();
}
function requireAdmin(req, res, next) {
  const { adminSecret } = req.body || {};
  if (adminSecret !== ADMIN_SECRET) return res.status(403).json({ ok: false, msg: 'Không có quyền' });
  next();
}

/* =====================================================================
 * 6. CONSTANTS
 * ===================================================================== */
const MOD_PLAN_REQUIRED = { aimbot: 'VIP', wallhack: 'PRO', speed: 'FREE', antiban: 'PRO', fly: 'VIP', norecoil: 'PRO', magicbullet: 'VIP' };
const PLAN_RANK = { FREE: 0, PRO: 1, VIP: 2 };
const SUPPORTED_GAMES = ['com.garena.game.kgvn', 'com.garena.game.lienquan', 'com.tencent.ig', 'com.dts.freefireth'];

/* =====================================================================
 * 7. KEY / DEVICE ROUTES
 * ===================================================================== */
app.post('/api/check-key', keyLimiter, (req, res) => {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  if (!found.used) {
    found.used = true;
    found.expiresAt = new Date(Date.now() + found.durationDays * 86400000).toISOString();
    saveDB();
  }
  return res.json({
    ok: true, msg: 'OK',
    expire: new Date(found.expiresAt).getTime(), plan: found.plan,
    isDeviceRegistered: !!(found.iccid && found.meid),
    deviceId: found.iccid ? makeDeviceId(found.iccid, found.meid) : null,
    deviceName: found.deviceName || null,
    hardLock: !!found.hardLock,
    changeCount: found.changeCount || 0, maxChanges: found.maxChanges,
    remainChanges: found.hardLock ? 0 : Math.max(0, (found.maxChanges||0) - (found.changeCount||0))
  });
});

app.post('/api/register-device', (req, res) => {
  const { key, iccid, meid, deviceName, hwid } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  const cleanICCID = normalizeICCID(iccid), cleanMEID = normalizeMEID(meid);
  if (!cleanICCID) return res.status(400).json({ ok: false, msg: 'ICCID không hợp lệ' });
  if (!cleanMEID) return res.status(400).json({ ok: false, msg: 'MEID không hợp lệ' });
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
  saveDB();
  return res.json({ ok: true, msg: found.hardLock ? 'Đăng ký OK (KHÓA CỨNG)' : 'Đăng ký OK', deviceId, deviceName: found.deviceName, registeredAt: found.registeredAt, hardLock: !!found.hardLock, changeCount: 0, maxChanges: found.maxChanges });
});

app.post('/api/device-info', (req, res) => {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  if (!found.iccid) return res.json({ ok: true, bound: false, hardLock: !!found.hardLock, msg: 'Chưa liên kết' });
  return res.json({
    ok: true, bound: true,
    deviceId: makeDeviceId(found.iccid, found.meid),
    deviceName: found.deviceName,
    iccidMasked: found.iccid.slice(0,4) + '****' + found.iccid.slice(-4),
    meidMasked: found.meid.slice(0,4) + '****' + found.meid.slice(-4),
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
  found.iccid = cleanICCID; found.meid = cleanMEID;
  found.deviceName = (deviceName || found.deviceName || 'iPhone').substring(0, 50);
  found.changeCount += 1;
  saveDB();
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
  saveDB();
  auditLog('UNBIND', { ip: req.ip, key: found.key, wasHardLock });
  return res.json({ ok: true, msg: 'Đã unbind', oldDeviceId, wasHardLock, hardLock: !!found.hardLock });
});

/* =====================================================================
 * 8. ADMIN ROUTES
 * ===================================================================== */
app.post('/api/admin/set-hardlock', requireAdmin, (req, res) => {
  const { key, hardLock } = req.body || {};
  if (typeof hardLock !== 'boolean') return res.status(400).json({ ok: false, msg: 'hardLock phải true/false' });
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  const old = !!found.hardLock;
  found.hardLock = hardLock;
  found.history.push({ action: 'SET_HARDLOCK', from: old, to: hardLock, at: new Date().toISOString() });
  saveDB();
  auditLog('SET_HARDLOCK', { ip: req.ip, key: found.key, old, new: hardLock });
  return res.json({ ok: true, msg: `Đã ${hardLock ? 'BẬT' : 'TẮT'}`, old, hardLock: found.hardLock });
});

app.post('/api/admin/reset-changes', requireAdmin, (req, res) => {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  found.changeCount = 0;
  found.history.push({ action: 'RESET_CHANGES', at: new Date().toISOString() });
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
  if (filter === 'active') keys = keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() > Date.now());
  if (filter === 'expired') keys = keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() <= Date.now());
  if (filter === 'unbound') keys = keys.filter(k => !k.bound);
  if (filter === 'bound') keys = keys.filter(k => k.bound);
  if (filter === 'hardlock') keys = keys.filter(k => k.hardLock);
  res.json({ ok: true, total: keys.length, keys });
});

app.post('/api/admin/gen-keys', requireAdmin, (req, res) => {
  const { count = 1, plan = 'VIP', durationDays = 30, hardLock = true, maxChanges = 0, prefix = 'ASTRA' } = req.body || {};
  if (count < 1 || count > 500) return res.status(400).json({ ok: false, msg: 'count 1-500' });
  if (!['VIP','PRO','FREE','CUSTOM'].includes(plan)) return res.status(400).json({ ok: false, msg: 'plan sai' });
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
  auditLog('GEN_KEYS', { ip: req.ip, count: newKeys.length, plan });
  return res.json({ ok: true, msg: `Tạo ${newKeys.length} key`, count: newKeys.length, keys: newKeys.map(k => k.key) });
});

app.post('/api/admin/delete-keys', requireAdmin, (req, res) => {
  const { keys = [] } = req.body || {};
  if (!Array.isArray(keys) || !keys.length) return res.status(400).json({ ok: false, msg: 'Cần mảng "keys"' });
  const removed = [];
  KEYS_DB.keys = KEYS_DB.keys.filter(k => { if (keys.includes(k.key)) { removed.push(k.key); return false; } return true; });
  saveDB();
  auditLog('DELETE_KEYS', { ip: req.ip, count: removed.length });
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
  res.json({ ok: true, total, active, expired, unused, bound, hardLocked, byPlan, uptime: Math.floor(process.uptime()), totalMatches: MATCHES_DB.matches.length, totalReplays: REPLAYS_DB.replays.length });
});

app.post('/api/admin/backup', requireAdmin, (req, res) => {
  const backup = { timestamp: new Date().toISOString(), version: '3.4.0', keys: KEYS_DB, matches: MATCHES_DB, replays: REPLAYS_DB, configs: CONFIGS_DB, modStates: MOD_STATES };
  auditLog('BACKUP', { ip: req.ip });
  return res.json({ ok: true, backup });
});

app.post('/api/admin/restore', requireAdmin, (req, res) => {
  const { backup } = req.body || {};
  if (!backup || !backup.keys) return res.status(400).json({ ok: false, msg: 'Backup không hợp lệ' });
  if (backup.keys) { KEYS_DB = backup.keys; saveDB(); }
  if (backup.matches) { MATCHES_DB = backup.matches; saveMatches(); }
  if (backup.replays) { REPLAYS_DB = backup.replays; saveReplays(); }
  if (backup.configs) { CONFIGS_DB = backup.configs; saveConfigs(); }
  if (backup.modStates) { MOD_STATES = backup.modStates; saveModStates(); }
  auditLog('RESTORE', { ip: req.ip });
  return res.json({ ok: true, msg: 'Đã restore' });
});

/* =====================================================================
 * 9. MOD STATE ROUTES (MỚI v3.4)
 * ===================================================================== */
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

  console.log(`[MOD] ${found.deviceName} | ${modId} → ${enabled ? 'ON' : 'OFF'}`);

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

/* =====================================================================
 * 10. INJECT ENGINE (DÙNG STATE)
 * ===================================================================== */
app.post('/api/inject', injectLimiter, requireBoundDevice, (req, res) => {
  const { game, timestamp } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  if (timestamp && Math.abs(Date.now() - timestamp) > 60000) return res.status(400).json({ ok: false, msg: 'Request hết hạn' });
  if (!SUPPORTED_GAMES.includes(game)) return res.status(400).json({ ok: false, msg: 'Game không hỗ trợ' });

  const activeMods = Object.keys(MOD_PLAN_REQUIRED).filter(m => state[m] === true);
  if (!activeMods.length) return res.status(400).json({ ok: false, msg: 'Chưa bật mod nào. Bật ít nhất 1 mod trước khi inject.' });

  const userRank = PLAN_RANK[found.plan] ?? 0;
  const invalidMods = activeMods.filter(m => { const need = MOD_PLAN_REQUIRED[m]; return need && userRank < PLAN_RANK[need]; });
  if (invalidMods.length) return res.status(403).json({ ok: false, msg: `Gói ${found.plan} không dùng: ${invalidMods.join(', ')}`, invalidMods });

  const config = {};
  activeMods.forEach(m => { config[m] = state.configs[m] || {}; });

  const payload = {
    sid: crypto.randomBytes(16).toString('hex'),
    game, mods: activeMods, config, deviceId,
    plan: found.plan, ts: Date.now(),
    sig: crypto.createHmac('sha256', ADMIN_SECRET).update(JSON.stringify({ game, mods: activeMods, config })).digest('hex').substring(0, 16)
  };
  const payloadBase64 = Buffer.from(JSON.stringify(payload)).toString('base64');

  console.log(`[INJECT] ${found.deviceName} | ${game} | ${activeMods.join(',')}`);

  return res.json({ ok: true, msg: `Inject OK (${activeMods.length} mods)`, payloadBase64, sid: payload.sid, mods: activeMods, config, deviceId, expiresIn: 300 });
});

/* =====================================================================
 * 11. AIMLOCK (DÙNG STATE)
 * ===================================================================== */
app.post('/api/aimlock', aimlockLimiter, requireBoundDevice, (req, res) => {
  const { touchX, touchY, targets = [] } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  if (touchX === undefined || touchY === undefined) return res.status(400).json({ ok: false, msg: 'Thiếu touchX/Y' });

  if (!state.aimbot) return res.json({ ok: true, active: false, msg: 'Aimbot tắt', processed: { x: touchX, y: touchY } });
  if (!targets.length) return res.json({ ok: true, active: true, noTarget: true, processed: { x: touchX, y: touchY } });

  const cfg = state.configs.aimbot || {};
  const fov = cfg.fov || 200;
  const smooth = (cfg.smooth || 50) / 100;
  const bone = cfg.bone || 'chest';

  const cx = 540, cy = 1200;
  let best = null, bestDist = Infinity;
  targets.forEach(t => { const d = Math.hypot(t.x - cx, t.y - cy); if (d < bestDist && d < fov) { bestDist = d; best = t; } });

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

/* =====================================================================
 * 12. SPEED (MỚI)
 * ===================================================================== */
app.post('/api/speed', requireBoundDevice, (req, res) => {
  const { deltaTime, baseSpeed } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  if (!state.speed) return res.json({ ok: true, active: false, speed: baseSpeed || 1 });

  const cfg = state.configs.speed || {};
  const multiplier = cfg.multiplier || 1.5;
  return res.json({ ok: true, active: true, baseSpeed: baseSpeed || 1, multiplier, speed: (baseSpeed || 1) * multiplier });
});

/* =====================================================================
 * 13. ANTIBAN (MỚI)
 * ===================================================================== */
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

/* =====================================================================
 * 14. MATCH & LEADERBOARD
 * ===================================================================== */
app.post('/api/match/save', requireBoundDevice, (req, res) => {
  const { game, result, kills, deaths, assists, duration, mods, sessionId } = req.body || {};
  const found = req.boundKey;
  if (!game || !result) return res.status(400).json({ ok: false, msg: 'Thiếu game/result' });
  const match = {
    id: 'M-' + crypto.randomBytes(8).toString('hex'),
    deviceId: makeDeviceId(found.iccid, found.meid),
    deviceName: found.deviceName, plan: found.plan, game, result,
    kills: parseInt(kills) || 0, deaths: parseInt(deaths) || 0, assists: parseInt(assists) || 0,
    duration: parseInt(duration) || 0, mods: mods || [], sessionId: sessionId || null,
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
  const matches = MATCHES_DB.matches.filter(m => m.deviceId === deviceId).slice(0, limit);
  return res.json({ ok: true, total: matches.length, matches });
});

app.post('/api/leaderboard', (req, res) => {
  const { game, metric = 'kills', period = 'all', limit = 20 } = req.body || {};
  const now = Date.now();
  const periods = { day: 86400000, week: 7*86400000, month: 30*86400000, all: Infinity };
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
  const sorted = Object.values(byDevice).sort((a, b) => b[metric] - a[metric]).slice(0, limit);
  return res.json({ ok: true, metric, period, total: sorted.length, leaderboard: sorted.map((d, i) => ({ rank: i + 1, ...d, kd: d.deaths > 0 ? (d.kills/d.deaths).toFixed(2) : d.kills })) });
});

/* =====================================================================
 * 15. REPLAY
 * ===================================================================== */
app.post('/api/replay/save', requireBoundDevice, (req, res) => {
  const { matchId, events } = req.body || {};
  const found = req.boundKey;
  if (!matchId || !events) return res.status(400).json({ ok: false, msg: 'Thiếu matchId/events' });
  const replay = { id: 'R-' + crypto.randomBytes(8).toString('hex'), matchId, deviceId: makeDeviceId(found.iccid, found.meid), events: Array.isArray(events) ? events.slice(0, 1000) : [], timestamp: Date.now() };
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
  const replays = REPLAYS_DB.replays.filter(r => r.deviceId === deviceId).slice(0, limit).map(r => ({ id: r.id, matchId: r.matchId, timestamp: r.timestamp, eventCount: r.events.length }));
  return res.json({ ok: true, total: replays.length, replays });
});

/* =====================================================================
 * 16. CONFIG SYNC
 * ===================================================================== */
app.post('/api/config/save', requireBoundDevice, (req, res) => {
  const { config } = req.body || {};
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  if (!config) return res.status(400).json({ ok: false, msg: 'Thiếu config' });
  CONFIGS_DB.configs[deviceId] = { config, updatedAt: Date.now() };
  saveConfigs();
  return res.json({ ok: true, msg: 'Đã lưu config' });
});

app.post('/api/config/load', (req, res) => {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  const deviceId = found.iccid ? makeDeviceId(found.iccid, found.meid) : null;
  const entry = CONFIGS_DB.configs[deviceId];
  if (!entry) return res.json({ ok: true, config: null, msg: 'Chưa có config' });
  return res.json({ ok: true, config: entry.config, updatedAt: entry.updatedAt });
});

/* =====================================================================
 * 17. STATUS
 * ===================================================================== */
app.get('/api/status', (req, res) => {
  cleanExpiredKeys();
  res.json({
    online: true, version: '3.4.0-ASTRA',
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

/* =====================================================================
 * 18. START
 * ===================================================================== */
app.listen(PORT, '0.0.0.0', () => {
  console.log('==================================================');
  console.log(`  🚀 ASTRA Server v3.4`);
  console.log(`  📂 DB: ${DB_FILE}`);
  console.log(`  🔑 Keys: ${KEYS_DB.keys.length} | 🎮 Matches: ${MATCHES_DB.matches.length} | 🎬 Replays: ${REPLAYS_DB.replays.length}`);
  console.log(`  🎮 Games: ${SUPPORTED_GAMES.length} | Mods: ${Object.keys(MOD_PLAN_REQUIRED).length}`);
  console.log(`  🧩 ModStates: ${Object.keys(MOD_STATES.states).length}`);
  console.log(`  🛡️  Admin: ${ADMIN_SECRET === 'ASTRA_ADMIN_SECRET_CHANGE_ME' ? '⚠️  ĐỔI NGAY!' : '✓'}`);
  console.log('==================================================');
});
