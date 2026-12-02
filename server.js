'use strict';

/* =====================================================================
 *  ASTRA SERVER v4.1 — Production-Ready (Fixed for Render)
 *  - Fix: Không crash khi thiếu ADMIN_SECRET/JWT_SECRET
 *  - Auto-generate secret nếu thiếu (chỉ warn, không exit)
 *  - Thêm /ping, xử lý EADDRINUSE, log an toàn
 * ===================================================================== */

const express     = require('express');
const crypto      = require('crypto');
const cors        = require('cors');
const fs          = require('fs');
const fsp         = require('fs/promises');
const path        = require('path');
const zlib        = require('zlib');
const helmet      = require('helmet');
const compression = require('compression');
const rateLimit   = require('express-rate-limit');
const jwt         = require('jsonwebtoken');
const { z }       = require('zod');
const pino        = require('pino');

/* =====================================================================
 * 1. CONFIG (env-driven + validate — KHÔNG CRASH)
 * ===================================================================== */
function safeSecret(envVal, fallbackPrefix) {
  // Nếu có env và KHÔNG phải placeholder → dùng
  if (envVal && !envVal.includes('CHANGE_ME') && envVal.length >= 16) return envVal;
  // Nếu không → tự sinh random (an toàn hơn hard-code)
  const generated = `${fallbackPrefix}_${crypto.randomBytes(32).toString('hex')}`;
  console.warn(`⚠️  [WARN] Thiếu ${fallbackPrefix} hợp lệ → dùng secret tự sinh (chỉ tồn tại trong RAM phiên này).`);
  console.warn(`⚠️  HÃY SET ENV "${fallbackPrefix}" TRÊN RENDER ĐỂ SECRET ỔN ĐỊNH GIỮA CÁC LẦN RESTART!`);
  return generated;
}

const CONFIG = {
  PORT          : parseInt(process.env.PORT || '3000', 10),
  NODE_ENV      : process.env.NODE_ENV || 'development',
  ADMIN_SECRET  : safeSecret(process.env.ADMIN_SECRET, 'ADMIN_SECRET'),
  JWT_SECRET    : safeSecret(process.env.JWT_SECRET,   'JWT_SECRET'),
  JWT_TTL       : process.env.JWT_TTL      || '2h',
  DATA_DIR      : process.env.DATA_DIR     || path.join(__dirname, 'data'),
  BACKUP_DIR    : process.env.BACKUP_DIR   || path.join(__dirname, 'backups'),
  LOG_LEVEL     : process.env.LOG_LEVEL    || 'info',
  MAX_KEYS      : parseInt(process.env.MAX_KEYS || '100000', 10),
  SAVE_DEBOUNCE : parseInt(process.env.SAVE_DEBOUNCE || '500', 10),
  AUTO_BACKUP_H : parseInt(process.env.AUTO_BACKUP_H || '6', 10),
};

// Cảnh báo (KHÔNG exit)
if (CONFIG.NODE_ENV === 'production') {
  if (!process.env.ADMIN_SECRET || process.env.ADMIN_SECRET.includes('CHANGE_ME')) {
    console.warn('🚨 [SECURITY] ADMIN_SECRET đang dùng giá trị tạm. Set ENV trên Render NGAY!');
  }
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.includes('CHANGE_ME')) {
    console.warn('🚨 [SECURITY] JWT_SECRET đang dùng giá trị tạm. Set ENV trên Render NGAY!');
  }
}

/* =====================================================================
 * 2. LOGGER
 * ===================================================================== */
let logger;
try {
  logger = pino({
    level: CONFIG.LOG_LEVEL,
    transport: CONFIG.NODE_ENV === 'development'
      ? { target: 'pino-pretty', options: { colorize: true, translateTime: 'HH:MM:ss' } }
      : undefined,
  });
} catch (e) {
  // Fallback nếu pino-pretty không có
  logger = pino({ level: CONFIG.LOG_LEVEL });
}

/* =====================================================================
 * 3. STORAGE ENGINE
 * ===================================================================== */
fs.mkdirSync(CONFIG.DATA_DIR,   { recursive: true });
fs.mkdirSync(CONFIG.BACKUP_DIR, { recursive: true });

const STORE = {
  paths: {
    keys      : path.join(CONFIG.DATA_DIR, 'keys.json'),
    matches   : path.join(CONFIG.DATA_DIR, 'matches.json'),
    replays   : path.join(CONFIG.DATA_DIR, 'replays.json'),
    configs   : path.join(CONFIG.DATA_DIR, 'configs.json'),
    modStates : path.join(CONFIG.DATA_DIR, 'mod_states.json'),
    audit     : path.join(CONFIG.DATA_DIR, 'audit.log'),
  },
  _timers: new Map(),

  load(file, fallback) {
    try {
      if (!fs.existsSync(file)) return fallback;
      const raw = fs.readFileSync(file, 'utf-8');
      if (!raw.trim()) return fallback;
      return JSON.parse(raw);
    } catch (e) {
      logger.error({ file, err: e.message }, 'Load failed, using fallback');
      return fallback;
    }
  },

  async _atomicWrite(file, data) {
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    await fsp.writeFile(tmp, JSON.stringify(data, null, 2), 'utf-8');
    await fsp.rename(tmp, file);
  },

  save(name, data) {
    const file = this.paths[name];
    if (!file) return;
    if (this._timers.has(name)) clearTimeout(this._timers.get(name));
    const t = setTimeout(() => {
      this._atomicWrite(file, data)
        .then(() => { if (CONFIG.NODE_ENV === 'development') logger.debug({ name }, 'saved'); })
        .catch(e => logger.error({ name, err: e.message }, 'save failed'));
      this._timers.delete(name);
    }, CONFIG.SAVE_DEBOUNCE);
    t.unref?.();
    this._timers.set(name, t);
  },

  flushSync(name, data) {
    try {
      const tmp = `${this.paths[name]}.${process.pid}.shutdown.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf-8');
      fs.renameSync(tmp, this.paths[name]);
    } catch (e) { logger.error({ name, err: e.message }, 'flush failed'); }
  },
};

/* =====================================================================
 * 4. DATABASE
 * ===================================================================== */
const DEFAULT_KEYS = [
  { key: "ASTRA-VIP-8888",  plan: "VIP",  durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: true,  registeredAt: null, history: [] },
  { key: "ASTRA-VIP-9999",  plan: "VIP",  durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: true,  registeredAt: null, history: [] },
  { key: "ASTRA-PRO-1111",  plan: "PRO",  durationDays: 14, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: false, registeredAt: null, history: [] },
  { key: "ASTRA-FREE-0000", plan: "FREE", durationDays: 3,  used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 1, hardLock: true,  registeredAt: null, history: [] }
];

const DB = {
  keys     : STORE.load(STORE.paths.keys,      { keys: structuredClone(DEFAULT_KEYS) }),
  matches  : STORE.load(STORE.paths.matches,   { matches: [] }),
  replays  : STORE.load(STORE.paths.replays,   { replays: [] }),
  configs  : STORE.load(STORE.paths.configs,   { configs: {} }),
  modStates: STORE.load(STORE.paths.modStates, { states: {} }),

  keyIndex: new Map(),
  deviceIndex: new Map(),

  _migrate() {
    if (!this.keys.keys) this.keys = { keys: structuredClone(DEFAULT_KEYS) };
    this.keys.keys.forEach(k => {
      k.hardLock    ??= false;
      k.changeCount ??= 0;
      k.maxChanges  ??= 3;
      if (!Array.isArray(k.history)) k.history = [];
    });
    this._reindex();
  },

  _reindex() {
    this.keyIndex.clear();
    this.deviceIndex.clear();
    for (const k of this.keys.keys) {
      this.keyIndex.set(k.key, k);
      if (k.iccid && k.meid) this.deviceIndex.set(`${k.iccid}|${k.meid}`, k);
    }
  },

  findByKey(key) { return this.keyIndex.get(String(key || '').trim().toUpperCase()); },
  findByDevice(iccid, meid) { return this.deviceIndex.get(`${iccid}|${meid}`); },

  upsertKey(k) {
    const existed = this.keyIndex.get(k.key);
    if (!existed) this.keys.keys.push(k);
    this.keyIndex.set(k.key, k);
    if (k.iccid && k.meid) this.deviceIndex.set(`${k.iccid}|${k.meid}`, k);
    this.saveKeys();
  },

  removeKey(key) {
    const k = this.keyIndex.get(key);
    if (!k) return false;
    this.keys.keys = this.keys.keys.filter(x => x.key !== key);
    this.keyIndex.delete(key);
    if (k.iccid && k.meid) this.deviceIndex.delete(`${k.iccid}|${k.meid}`);
    this.saveKeys();
    return true;
  },

  saveKeys()      { STORE.save('keys', this.keys); },
  saveMatches()   { STORE.save('matches', this.matches); },
  saveReplays()   { STORE.save('replays', this.replays); },
  saveConfigs()   { STORE.save('configs', this.configs); },
  saveModStates() { STORE.save('modStates', this.modStates); },
};

DB._migrate();

/* =====================================================================
 * 5. UTILITIES
 * ===================================================================== */
function getHWID(req) {
  const raw = (req.headers['user-agent'] || '') + (req.ip || '') + (req.headers['accept-language'] || '');
  return crypto.createHash('sha256').update(raw).digest('hex').substring(0, 32);
}
function normalizeICCID(raw) {
  if (!raw) return null;
  const s = String(raw).replace(/[\s-]/g, '');
  return /^\d{19,20}$/.test(s) ? s : null;
}
function normalizeMEID(raw) {
  if (!raw) return null;
  const s = String(raw).replace(/[\s:-]/g, '').toUpperCase();
  if (/^[0-9A-F]{14}$/.test(s)) return s;
  if (/^\d{18}$/.test(s)) return s;
  return null;
}
function makeDeviceId(iccid, meid) {
  if (!iccid || !meid) return null;
  return crypto.createHash('sha256').update(`${iccid}|${meid}`).digest('hex').substring(0, 20).toUpperCase();
}
function generateKeyString(prefix = 'ASTRA', plan = 'VIP', length = 8) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = '';
  for (let i = 0; i < length; i++) s += chars[crypto.randomInt(0, chars.length)];
  return `${prefix}-${plan}-${s}`;
}
function timingSafeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

const auditStream = fs.createWriteStream(STORE.paths.audit, { flags: 'a' });
function auditLog(action, data) {
  try {
    auditStream.write(JSON.stringify({ t: new Date().toISOString(), action, ...data }) + '\n');
  } catch (e) { logger.warn({ err: e.message }, 'audit write failed'); }
}

/* =====================================================================
 * 6. JWT SESSION
 * ===================================================================== */
function issueSession(found) {
  return jwt.sign(
    { sub: found.key, plan: found.plan, did: found.iccid ? makeDeviceId(found.iccid, found.meid) : null },
    CONFIG.JWT_SECRET,
    { expiresIn: CONFIG.JWT_TTL, issuer: 'astra' }
  );
}
function verifySession(token) {
  try { return jwt.verify(token, CONFIG.JWT_SECRET, { issuer: 'astra' }); }
  catch { return null; }
}

/* =====================================================================
 * 7. NONCE STORE
 * ===================================================================== */
const NONCE_TTL = 5 * 60 * 1000;
const nonces = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [n, exp] of nonces) if (exp < now) nonces.delete(n);
}, 60 * 1000).unref();

function useNonce(nonce) {
  if (!nonce || typeof nonce !== 'string' || nonce.length < 8) return false;
  if (nonces.has(nonce)) return false;
  nonces.set(nonce, Date.now() + NONCE_TTL);
  return true;
}

/* =====================================================================
 * 8. EXPRESS APP
 * ===================================================================== */
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(compression());
app.use(express.json({ limit: '2mb' }));

app.use((req, res, next) => {
  const t0 = process.hrtime.bigint();
  res.on('finish', () => {
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    logger.info({ m: req.method, p: req.path, s: res.statusCode, ms: +ms.toFixed(1), ip: req.ip });
  });
  next();
});

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; this.expose = true; }
}

app.use((err, req, res, _next) => {
  logger.error({ err: err.message, stack: err.stack, path: req.path });
  const status = err.status || 500;
  res.status(status).json({ ok: false, msg: err.expose ? err.message : 'Lỗi máy chủ' });
});

/* =====================================================================
 * 9. VALIDATION SCHEMAS
 * ===================================================================== */
const S = {
  key: z.string().trim().min(4).max(64),
  iccid: z.string().min(19).max(24),
  meid: z.string().min(14).max(24),
  deviceName: z.string().max(50).optional(),
  adminSecret: z.string(),
  jwt: z.string().min(20),
  nonce: z.string().min(8).max(64).optional(),
  game: z.enum(['com.garena.game.kgvn','com.garena.game.lienquan','com.tencent.ig','com.dts.freefireth']),
  modId: z.enum(['aimbot','wallhack','speed','antiban','fly','norecoil','magicbullet']),
};

function parse(schema, data) {
  const r = schema.safeParse(data);
  if (!r.success) throw new HttpError(400, r.error.errors[0]?.message || 'Dữ liệu không hợp lệ');
  return r.data;
}

/* =====================================================================
 * 10. RATE LIMITERS
 * ===================================================================== */
const rlIP     = rateLimit({ windowMs: 60_000, max: 120, standardHeaders: true, legacyHeaders: false });
const rlKey    = rateLimit({ windowMs: 60_000, max: 30, keyGenerator: req => req.body?.key || req.ip, message: { ok: false, msg: 'Quá nhiều lần thử (key)' } });
const rlInject = rateLimit({ windowMs: 60_000, max: 60, keyGenerator: req => req.body?.key || req.ip });
const rlAim    = rateLimit({ windowMs: 1_000,  max: 30, keyGenerator: req => req.body?.key || req.ip });
app.use(rlIP);

/* =====================================================================
 * 11. AUTH MIDDLEWARE
 * ===================================================================== */
function requireAdmin(req, _res, next) {
  const provided = req.body?.adminSecret || req.headers['x-admin-secret'];
  if (!provided || !timingSafeEqual(provided, CONFIG.ADMIN_SECRET)) {
    return next(new HttpError(403, 'Không có quyền'));
  }
  next();
}

function findValidKey(raw) {
  if (!raw) throw new HttpError(400, 'Thiếu key');
  const found = DB.findByKey(raw);
  if (!found) throw new HttpError(404, 'Key không tồn tại');
  if (found.expiresAt && Date.now() > new Date(found.expiresAt).getTime())
    throw new HttpError(403, 'Key đã hết hạn');
  return found;
}

function requireBoundDevice(req, _res, next) {
  const token = req.headers['authorization']?.replace(/^Bearer\s+/i, '') || req.body?.jwt;
  const session = token && verifySession(token);
  if (!session) return next(new HttpError(401, 'JWT không hợp lệ hoặc hết hạn'));

  const found = DB.findByKey(session.sub);
  if (!found) return next(new HttpError(404, 'Key không tồn tại'));
  if (found.expiresAt && Date.now() > new Date(found.expiresAt).getTime())
    return next(new HttpError(403, 'Key đã hết hạn'));
  if (!found.iccid || !found.meid)
    return next(new HttpError(403, 'Chưa đăng ký thiết bị'));

  req.boundKey = found;
  req.session  = session;
  next();
}

/* =====================================================================
 * 12. CONSTANTS
 * ===================================================================== */
const MOD_PLAN_REQUIRED = { aimbot: 'VIP', wallhack: 'PRO', speed: 'FREE', antiban: 'PRO', fly: 'VIP', norecoil: 'PRO', magicbullet: 'VIP' };
const PLAN_RANK = { FREE: 0, PRO: 1, VIP: 2 };
const SUPPORTED_GAMES = ['com.garena.game.kgvn','com.garena.game.lienquan','com.tencent.ig','com.dts.freefireth'];

/* =====================================================================
 * 13. KEY / DEVICE ROUTES
 * ===================================================================== */
app.post('/api/check-key', rlKey, wrap(async (req, res) => {
  const { key } = parse(z.object({ key: S.key }), req.body);
  const found = findValidKey(key);

  if (!found.used) {
    found.used = true;
    found.expiresAt = new Date(Date.now() + found.durationDays * 86400000).toISOString();
    DB.saveKeys();
  }

  const jwtToken = issueSession(found);
  return res.json({
    ok: true, msg: 'OK',
    expire: new Date(found.expiresAt).getTime(),
    plan: found.plan,
    jwt: jwtToken,
    isDeviceRegistered: !!(found.iccid && found.meid),
    deviceId: found.iccid ? makeDeviceId(found.iccid, found.meid) : null,
    deviceName: found.deviceName || null,
    hardLock: !!found.hardLock,
    changeCount: found.changeCount || 0,
    maxChanges: found.maxChanges,
    remainChanges: found.hardLock ? 0 : Math.max(0, (found.maxChanges || 0) - (found.changeCount || 0)),
  });
}));

app.post('/api/register-device', wrap(async (req, res) => {
  const body = parse(z.object({
    key: S.key,
    iccid: S.iccid,
    meid: S.meid,
    deviceName: S.deviceName,
    hwid: z.string().optional(),
  }), req.body);

  const found = findValidKey(body.key);
  const cleanICCID = normalizeICCID(body.iccid);
  const cleanMEID  = normalizeMEID(body.meid);
  if (!cleanICCID) throw new HttpError(400, 'ICCID không hợp lệ');
  if (!cleanMEID)  throw new HttpError(400, 'MEID không hợp lệ');

  const deviceId = makeDeviceId(cleanICCID, cleanMEID);
  const nowIso = new Date().toISOString();

  if (found.iccid && found.meid) {
    if (found.iccid === cleanICCID && found.meid === cleanMEID) {
      if (body.deviceName) { found.deviceName = body.deviceName; DB.saveKeys(); }
      return res.json({ ok: true, msg: 'Đã liên kết đúng', deviceId, deviceName: found.deviceName || 'iPhone', registeredAt: found.registeredAt, hardLock: !!found.hardLock, changeCount: found.changeCount || 0, maxChanges: found.maxChanges });
    }
    if (found.hardLock) throw new HttpError(423, '🔒 Đã KHÓA CỨNG thiết bị khác');
    throw new HttpError(403, 'Đã liên kết thiết bị khác. Dùng /api/change-device');
  }

  const dup = DB.findByDevice(cleanICCID, cleanMEID);
  if (dup && dup.key !== found.key) throw new HttpError(409, 'Thiết bị đã liên kết key khác');

  found.iccid = cleanICCID;
  found.meid = cleanMEID;
  found.deviceName = (body.deviceName || 'iPhone').substring(0, 50);
  found.hwid = body.hwid || getHWID(req);
  found.registeredAt = nowIso;
  found.history.push({ action: 'REGISTER', iccid: cleanICCID, meid: cleanMEID, hardLock: !!found.hardLock, at: nowIso });
  DB.upsertKey(found);

  return res.json({
    ok: true, msg: found.hardLock ? 'Đăng ký OK (KHÓA CỨNG)' : 'Đăng ký OK',
    deviceId, deviceName: found.deviceName, registeredAt: found.registeredAt,
    hardLock: !!found.hardLock, changeCount: 0, maxChanges: found.maxChanges,
    jwt: issueSession(found),
  });
}));

app.post('/api/device-info', wrap(async (req, res) => {
  const { key } = parse(z.object({ key: S.key }), req.body);
  const found = findValidKey(key);
  if (!found.iccid) return res.json({ ok: true, bound: false, hardLock: !!found.hardLock, msg: 'Chưa liên kết' });
  return res.json({
    ok: true, bound: true,
    deviceId: makeDeviceId(found.iccid, found.meid),
    deviceName: found.deviceName,
    iccidMasked: found.iccid.slice(0,4) + '****' + found.iccid.slice(-4),
    meidMasked : found.meid.slice(0,4)  + '****' + found.meid.slice(-4),
    registeredAt: found.registeredAt,
    hardLock: !!found.hardLock,
    changeCount: found.changeCount || 0,
    maxChanges: found.maxChanges,
    remainChanges: found.hardLock ? 0 : Math.max(0, found.maxChanges - (found.changeCount || 0)),
  });
}));

app.post('/api/change-device', wrap(async (req, res) => {
  const body = parse(z.object({ key: S.key, iccid: S.iccid, meid: S.meid, deviceName: S.deviceName, reason: z.string().max(200).optional() }), req.body);
  const found = findValidKey(body.key);
  if (!found.iccid) throw new HttpError(400, 'Chưa đăng ký thiết bị');
  if (found.hardLock) throw new HttpError(423, '🔒 KHÓA CỨNG. Liên hệ admin.');

  const cleanICCID = normalizeICCID(body.iccid);
  const cleanMEID  = normalizeMEID(body.meid);
  if (!cleanICCID || !cleanMEID) throw new HttpError(400, 'ICCID/MEID không hợp lệ');
  if (found.iccid === cleanICCID && found.meid === cleanMEID)
    return res.json({ ok: true, msg: 'Trùng thiết bị hiện tại', deviceId: makeDeviceId(cleanICCID, cleanMEID) });

  if ((found.changeCount || 0) >= found.maxChanges)
    throw new HttpError(429, `Đã đổi tối đa (${found.maxChanges} lần)`);

  const dup = DB.findByDevice(cleanICCID, cleanMEID);
  if (dup && dup.key !== found.key) throw new HttpError(409, 'Thiết bị đã liên kết key khác');

  const oldDeviceId = makeDeviceId(found.iccid, found.meid);
  const nowIso = new Date().toISOString();
  found.history.push({ action: 'CHANGE', from: { iccid: found.iccid, meid: found.meid }, to: { iccid: cleanICCID, meid: cleanMEID }, reason: body.reason || '', at: nowIso });
  DB.deviceIndex.delete(`${found.iccid}|${found.meid}`);
  found.iccid = cleanICCID;
  found.meid = cleanMEID;
  found.deviceName = (body.deviceName || found.deviceName || 'iPhone').substring(0, 50);
  found.changeCount = (found.changeCount || 0) + 1;
  DB.upsertKey(found);

  return res.json({
    ok: true, msg: 'Đổi OK',
    oldDeviceId, newDeviceId: makeDeviceId(cleanICCID, cleanMEID),
    changeCount: found.changeCount, maxChanges: found.maxChanges,
    remainChanges: found.maxChanges - found.changeCount, deviceName: found.deviceName,
  });
}));

app.post('/api/unbind', requireAdmin, wrap(async (req, res) => {
  const { key, resetHardLock } = req.body || {};
  const found = findValidKey(key);
  if (!found.iccid) return res.json({ ok: true, msg: 'Chưa liên kết' });

  const oldDeviceId = makeDeviceId(found.iccid, found.meid);
  const wasHardLock = !!found.hardLock;
  const nowIso = new Date().toISOString();

  DB.deviceIndex.delete(`${found.iccid}|${found.meid}`);
  found.history.push({ action: 'UNBIND', iccid: found.iccid, meid: found.meid, hardLock: wasHardLock, at: nowIso });
  found.iccid = found.meid = found.deviceName = found.registeredAt = null;
  found.changeCount = 0;
  if (resetHardLock === true) { found.hardLock = false; found.history.push({ action: 'RESET_HARDLOCK', at: nowIso }); }
  DB.saveKeys();

  auditLog('UNBIND', { ip: req.ip, key: found.key, wasHardLock });
  return res.json({ ok: true, msg: 'Đã unbind', oldDeviceId, wasHardLock, hardLock: !!found.hardLock });
}));

/* =====================================================================
 * 14. ADMIN ROUTES
 * ===================================================================== */
app.post('/api/admin/set-hardlock', requireAdmin, wrap(async (req, res) => {
  const { key, hardLock } = parse(z.object({ key: S.key, hardLock: z.boolean() }), req.body);
  const found = findValidKey(key);
  const old = !!found.hardLock;
  found.hardLock = hardLock;
  found.history.push({ action: 'SET_HARDLOCK', from: old, to: hardLock, at: new Date().toISOString() });
  DB.saveKeys();
  auditLog('SET_HARDLOCK', { ip: req.ip, key: found.key, old, new: hardLock });
  return res.json({ ok: true, msg: `Đã ${hardLock ? 'BẬT' : 'TẮT'}`, old, hardLock: found.hardLock });
}));

app.post('/api/admin/reset-changes', requireAdmin, wrap(async (req, res) => {
  const { key } = parse(z.object({ key: S.key }), req.body);
  const found = findValidKey(key);
  found.changeCount = 0;
  found.history.push({ action: 'RESET_CHANGES', at: new Date().toISOString() });
  DB.saveKeys();
  return res.json({ ok: true, msg: 'Đã reset' });
}));

app.post('/api/admin/list-keys', requireAdmin, wrap(async (req, res) => {
  const { filter } = req.body || {};
  const now = Date.now();
  let keys = DB.keys.keys.map(k => ({
    key: k.key, plan: k.plan, used: k.used, hardLock: !!k.hardLock,
    bound: !!(k.iccid && k.meid), deviceName: k.deviceName,
    deviceId: k.iccid ? makeDeviceId(k.iccid, k.meid) : null,
    expiresAt: k.expiresAt,
    remainDays: k.expiresAt ? Math.max(0, Math.ceil((new Date(k.expiresAt).getTime() - now) / 86400000)) : null,
    changeCount: k.changeCount || 0, maxChanges: k.maxChanges,
    registeredAt: k.registeredAt,
  }));
  if (filter === 'active')   keys = keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() > now);
  if (filter === 'expired')  keys = keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() <= now);
  if (filter === 'unbound')  keys = keys.filter(k => !k.bound);
  if (filter === 'bound')    keys = keys.filter(k => k.bound);
  if (filter === 'hardlock') keys = keys.filter(k => k.hardLock);
  res.json({ ok: true, total: keys.length, keys });
}));

app.post('/api/admin/gen-keys', requireAdmin, wrap(async (req, res) => {
  const body = parse(z.object({
    count: z.number().int().min(1).max(500).default(1),
    plan: z.enum(['VIP','PRO','FREE','CUSTOM']).default('VIP'),
    durationDays: z.number().int().min(1).max(3650).default(30),
    hardLock: z.boolean().default(true),
    maxChanges: z.number().int().min(0).max(100).default(0),
    prefix: z.string().max(16).default('ASTRA'),
  }), req.body);

  if (DB.keys.keys.length + body.count > CONFIG.MAX_KEYS)
    throw new HttpError(400, `Vượt giới hạn ${CONFIG.MAX_KEYS} keys`);

  const newKeys = [];
  let attempts = 0;
  while (newKeys.length < body.count && attempts < body.count * 10) {
    attempts++;
    const keyStr = generateKeyString(body.prefix, body.plan);
    if (DB.keyIndex.has(keyStr)) continue;
    newKeys.push({
      key: keyStr, plan: body.plan, durationDays: body.durationDays,
      used: false, hwid: null, iccid: null, meid: null, deviceName: null,
      expiresAt: null, changeCount: 0,
      maxChanges: body.hardLock ? 0 : body.maxChanges,
      hardLock: body.hardLock, registeredAt: null, history: [],
      createdAt: new Date().toISOString(),
    });
  }
  newKeys.forEach(k => DB.upsertKey(k));
  auditLog('GEN_KEYS', { ip: req.ip, count: newKeys.length, plan: body.plan });
  return res.json({ ok: true, msg: `Tạo ${newKeys.length} key`, count: newKeys.length, keys: newKeys.map(k => k.key) });
}));

app.post('/api/admin/delete-keys', requireAdmin, wrap(async (req, res) => {
  const { keys } = parse(z.object({ keys: z.array(z.string()).min(1).max(500) }), req.body);
  const removed = [];
  for (const k of keys) if (DB.removeKey(k)) removed.push(k);
  auditLog('DELETE_KEYS', { ip: req.ip, count: removed.length });
  return res.json({ ok: true, msg: `Xóa ${removed.length} key`, removed, remain: DB.keys.keys.length });
}));

app.post('/api/admin/stats', requireAdmin, wrap(async (req, res) => {
  const now = Date.now();
  const K = DB.keys.keys;
  res.json({
    ok: true,
    total: K.length,
    active: K.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() > now).length,
    expired: K.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() <= now).length,
    unused: K.filter(k => !k.used).length,
    bound: K.filter(k => k.iccid && k.meid).length,
    hardLocked: K.filter(k => k.hardLock).length,
    byPlan: K.reduce((a, k) => (a[k.plan] = (a[k.plan] || 0) + 1, a), {}),
    uptime: Math.floor(process.uptime()),
    totalMatches: DB.matches.matches.length,
    totalReplays: DB.replays.replays.length,
  });
}));

app.post('/api/admin/backup', requireAdmin, wrap(async (req, res) => {
  const backup = {
    timestamp: new Date().toISOString(), version: '4.1.0',
    keys: DB.keys, matches: DB.matches, replays: DB.replays,
    configs: DB.configs, modStates: DB.modStates,
  };
  const fname = `backup_${Date.now()}.json`;
  await fsp.writeFile(path.join(CONFIG.BACKUP_DIR, fname), JSON.stringify(backup), 'utf-8');
  auditLog('BACKUP', { ip: req.ip, file: fname });
  return res.json({ ok: true, file: fname, backup });
}));

app.post('/api/admin/restore', requireAdmin, wrap(async (req, res) => {
  const { backup } = req.body || {};
  if (!backup || !backup.keys) throw new HttpError(400, 'Backup không hợp lệ');
  if (backup.keys)      { DB.keys      = backup.keys;      DB._migrate(); DB.saveKeys(); }
  if (backup.matches)   { DB.matches   = backup.matches;   DB.saveMatches(); }
  if (backup.replays)   { DB.replays   = backup.replays;   DB.saveReplays(); }
  if (backup.configs)   { DB.configs   = backup.configs;   DB.saveConfigs(); }
  if (backup.modStates) { DB.modStates = backup.modStates; DB.saveModStates(); }
  auditLog('RESTORE', { ip: req.ip });
  return res.json({ ok: true, msg: 'Đã restore' });
}));

/* =====================================================================
 * 15. MOD STATE
 * ===================================================================== */
function getModState(deviceId) {
  if (!DB.modStates.states[deviceId]) {
    DB.modStates.states[deviceId] = {
      aimbot: false, wallhack: false, speed: false, antiban: false,
      fly: false, norecoil: false, magicbullet: false,
      configs: {}, version: 0, lastUpdate: Date.now(),
    };
  }
  return DB.modStates.states[deviceId];
}

app.post('/api/mod/toggle', requireBoundDevice, wrap(async (req, res) => {
  const { modId, enabled, config } = parse(z.object({
    modId: S.modId, enabled: z.boolean(), config: z.record(z.any()).optional(),
  }), req.body);

  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const userRank = PLAN_RANK[found.plan] ?? 0;
  const requiredRank = PLAN_RANK[MOD_PLAN_REQUIRED[modId]] ?? 0;
  if (userRank < requiredRank)
    throw new HttpError(403, `Gói ${found.plan} cần ${MOD_PLAN_REQUIRED[modId]}`);

  const state = getModState(deviceId);
  state[modId] = enabled;
  if (config) state.configs[modId] = config;
  state.version++;
  state.lastUpdate = Date.now();
  DB.saveModStates();

  logger.info({ deviceId, deviceName: found.deviceName, modId, enabled }, 'mod toggled');
  return res.json({ ok: true, msg: `${enabled ? 'BẬT' : 'TẮT'} ${modId}`, modId, enabled, config: state.configs[modId] || null, version: state.version });
}));

app.post('/api/mod/status', requireBoundDevice, wrap(async (req, res) => {
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  return res.json({ ok: true, state: getModState(deviceId) });
}));

app.post('/api/mod/config', requireBoundDevice, wrap(async (req, res) => {
  const { modId, config } = parse(z.object({ modId: S.modId, config: z.record(z.any()) }), req.body);
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);
  state.configs[modId] = config;
  state.version++;
  state.lastUpdate = Date.now();
  DB.saveModStates();
  return res.json({ ok: true, msg: 'Đã cập nhật config', config, version: state.version });
}));

/* =====================================================================
 * 16. INJECT
 * ===================================================================== */
app.post('/api/inject', rlInject, requireBoundDevice, wrap(async (req, res) => {
  const { game, timestamp, nonce } = parse(z.object({
    game: S.game,
    timestamp: z.number().optional(),
    nonce: S.nonce,
  }), req.body);

  if (timestamp && Math.abs(Date.now() - timestamp) > 60_000)
    throw new HttpError(400, 'Request hết hạn');
  if (!useNonce(nonce || crypto.randomBytes(16).toString('hex')))
    throw new HttpError(409, 'Nonce đã dùng (replay attack)');

  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  const activeMods = Object.keys(MOD_PLAN_REQUIRED).filter(m => state[m] === true);
  if (!activeMods.length) throw new HttpError(400, 'Chưa bật mod nào. Bật ít nhất 1 mod trước khi inject.');

  const userRank = PLAN_RANK[found.plan] ?? 0;
  const invalidMods = activeMods.filter(m => userRank < (PLAN_RANK[MOD_PLAN_REQUIRED[m]] ?? 0));
  if (invalidMods.length)
    throw new HttpError(403, `Gói ${found.plan} không dùng: ${invalidMods.join(', ')}`);

  const config = Object.fromEntries(activeMods.map(m => [m, state.configs[m] || {}]));
  const payload = {
    sid: crypto.randomBytes(16).toString('hex'),
    game, mods: activeMods, config, deviceId,
    plan: found.plan, ts: Date.now(),
  };
  payload.sig = crypto.createHmac('sha256', CONFIG.ADMIN_SECRET)
    .update(JSON.stringify(payload)).digest('hex').substring(0, 16);
  const payloadBase64 = Buffer.from(JSON.stringify(payload)).toString('base64');

  logger.info({ deviceId, deviceName: found.deviceName, game, mods: activeMods }, 'inject');
  return res.json({ ok: true, msg: `Inject OK (${activeMods.length} mods)`, payloadBase64, sid: payload.sid, mods: activeMods, config, deviceId, expiresIn: 300 });
}));

/* =====================================================================
 * 17. AIMLOCK / SPEED / ANTIBAN
 * ===================================================================== */
app.post('/api/aimlock', rlAim, requireBoundDevice, wrap(async (req, res) => {
  const { touchX, touchY, targets = [] } = parse(z.object({
    touchX: z.number(), touchY: z.number(),
    targets: z.array(z.object({ x: z.number(), y: z.number() })).max(50).default([]),
  }), req.body);

  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  const state = getModState(deviceId);

  if (!state.aimbot) return res.json({ ok: true, active: false, msg: 'Aimbot tắt', processed: { x: touchX, y: touchY } });
  if (!targets.length) return res.json({ ok: true, active: true, noTarget: true, processed: { x: touchX, y: touchY } });

  const cfg = state.configs.aimbot || {};
  const fov = Math.max(10, Math.min(1000, cfg.fov || 200));
  const smooth = Math.max(0, Math.min(100, cfg.smooth || 50)) / 100;
  const bone = cfg.bone || 'chest';

  const cx = 540, cy = 1200;
  let best = null, bestDist = Infinity;
  for (const t of targets) {
    const d = Math.hypot(t.x - cx, t.y - cy);
    if (d < bestDist && d < fov) { bestDist = d; best = t; }
  }
  if (!best) return res.json({ ok: true, active: true, noTarget: true, processed: { x: touchX, y: touchY } });

  const boneY = { head: best.y - 20, chest: best.y, body: best.y + 30 }[bone] ?? best.y;
  const factor = 1 - smooth * 0.5;
  return res.json({
    ok: true, active: true,
    original: { x: touchX, y: touchY },
    processed: { x: Math.round(touchX + (best.x - touchX) * factor), y: Math.round(touchY + (boneY - touchY) * factor) },
    target: { x: Math.round(best.x), y: Math.round(best.y), distance: Math.round(bestDist), bone },
    config: { fov, smooth: smooth * 100, bone },
  });
}));

app.post('/api/speed', requireBoundDevice, wrap(async (req, res) => {
  const { deltaTime, baseSpeed = 1 } = parse(z.object({
    deltaTime: z.number().optional(), baseSpeed: z.number().min(0).max(100).default(1),
  }), req.body);
  const state = getModState(makeDeviceId(req.boundKey.iccid, req.boundKey.meid));
  if (!state.speed) return res.json({ ok: true, active: false, speed: baseSpeed });
  const multiplier = Math.max(1, Math.min(5, (state.configs.speed || {}).multiplier || 1.5));
  return res.json({ ok: true, active: true, baseSpeed, multiplier, speed: +(baseSpeed * multiplier).toFixed(3) });
}));

app.post('/api/antiban/check', requireBoundDevice, wrap(async (req, res) => {
  const state = getModState(makeDeviceId(req.boundKey.iccid, req.boundKey.meid));
  if (!state.antiban) return res.json({ ok: true, active: false, level: 'off' });
  const cfg = state.configs.antiban || {};
  return res.json({
    ok: true, active: true,
    level: cfg.level || 'medium',
    features: { spoofMAC: cfg.spoofMAC !== false, hideRoot: cfg.hideRoot !== false, cleanMemory: true },
    timestamp: Date.now(),
  });
}));

/* =====================================================================
 * 18. MATCH / LEADERBOARD
 * ===================================================================== */
app.post('/api/match/save', requireBoundDevice, wrap(async (req, res) => {
  const body = parse(z.object({
    game: S.game,
    result: z.enum(['win','lose','draw']),
    kills:   z.number().int().min(0).max(200).default(0),
    deaths:  z.number().int().min(0).max(200).default(0),
    assists: z.number().int().min(0).max(200).default(0),
    duration: z.number().int().min(0).max(7200).default(0),
    mods: z.array(z.string()).max(20).default([]),
    sessionId: z.string().max(64).nullable().optional(),
  }), req.body);

  const found = req.boundKey;
  const match = {
    id: 'M-' + crypto.randomBytes(8).toString('hex'),
    deviceId: makeDeviceId(found.iccid, found.meid),
    deviceName: found.deviceName, plan: found.plan,
    ...body, timestamp: Date.now(), date: new Date().toISOString(),
  };
  DB.matches.matches.unshift(match);
  if (DB.matches.matches.length > 10_000) DB.matches.matches.length = 10_000;
  DB.saveMatches();
  return res.json({ ok: true, msg: 'Đã lưu match', matchId: match.id, match });
}));

app.post('/api/match/history', wrap(async (req, res) => {
  const { key, limit = 50 } = parse(z.object({ key: S.key, limit: z.number().int().min(1).max(500).default(50) }), req.body);
  const found = findValidKey(key);
  const deviceId = found.iccid ? makeDeviceId(found.iccid, found.meid) : null;
  const matches = DB.matches.matches.filter(m => m.deviceId === deviceId).slice(0, limit);
  return res.json({ ok: true, total: matches.length, matches });
}));

app.post('/api/leaderboard', wrap(async (req, res) => {
  const { game, metric = 'kills', period = 'all', limit = 20 } = parse(z.object({
    game: S.game.optional(),
    metric: z.enum(['kills','deaths','wins','matches']).default('kills'),
    period: z.enum(['day','week','month','all']).default('all'),
    limit: z.number().int().min(1).max(100).default(20),
  }), req.body);

  const periods = { day: 86400000, week: 7*86400000, month: 30*86400000, all: Infinity };
  const cutoff = Date.now() - (periods[period] || Infinity);
  let matches = DB.matches.matches.filter(m => m.timestamp >= cutoff);
  if (game) matches = matches.filter(m => m.game === game);

  const byDevice = new Map();
  for (const m of matches) {
    let d = byDevice.get(m.deviceId);
    if (!d) { d = { deviceId: m.deviceId, deviceName: m.deviceName, plan: m.plan, kills: 0, deaths: 0, wins: 0, matches: 0 }; byDevice.set(m.deviceId, d); }
    d.kills += m.kills; d.deaths += m.deaths;
    d.wins += m.result === 'win' ? 1 : 0; d.matches += 1;
  }
  const sorted = [...byDevice.values()].sort((a, b) => b[metric] - a[metric]).slice(0, limit);
  return res.json({
    ok: true, metric, period, total: sorted.length,
    leaderboard: sorted.map((d, i) => ({ rank: i + 1, ...d, kd: d.deaths > 0 ? +(d.kills / d.deaths).toFixed(2) : d.kills })),
  });
}));

/* =====================================================================
 * 19. REPLAY
 * ===================================================================== */
app.post('/api/replay/save', requireBoundDevice, wrap(async (req, res) => {
  const { matchId, events } = parse(z.object({
    matchId: z.string().min(1).max(64),
    events: z.array(z.any()).min(1).max(2000),
  }), req.body);

  const found = req.boundKey;
  const replay = {
    id: 'R-' + crypto.randomBytes(8).toString('hex'),
    matchId,
    deviceId: makeDeviceId(found.iccid, found.meid),
    eventsGz: zlib.gzipSync(JSON.stringify(events)).toString('base64'),
    eventCount: events.length,
    timestamp: Date.now(),
  };
  DB.replays.replays.unshift(replay);
  if (DB.replays.replays.length > 1000) DB.replays.replays.length = 1000;
  DB.saveReplays();
  return res.json({ ok: true, msg: 'Đã lưu replay', replayId: replay.id });
}));

app.post('/api/replay/get', wrap(async (req, res) => {
  const { replayId, matchId } = req.body || {};
  let r = null;
  if (replayId) r = DB.replays.replays.find(x => x.id === replayId);
  if (!r && matchId) r = DB.replays.replays.find(x => x.matchId === matchId);
  if (!r) throw new HttpError(404, 'Không tìm thấy');
  const events = JSON.parse(zlib.gunzipSync(Buffer.from(r.eventsGz, 'base64')).toString('utf-8'));
  return res.json({ ok: true, replay: { id: r.id, matchId: r.matchId, deviceId: r.deviceId, timestamp: r.timestamp, events } });
}));

app.post('/api/replay/list', wrap(async (req, res) => {
  const { key, limit = 20 } = parse(z.object({ key: S.key, limit: z.number().int().min(1).max(100).default(20) }), req.body);
  const found = findValidKey(key);
  const deviceId = found.iccid ? makeDeviceId(found.iccid, found.meid) : null;
  const replays = DB.replays.replays
    .filter(r => r.deviceId === deviceId)
    .slice(0, limit)
    .map(r => ({ id: r.id, matchId: r.matchId, timestamp: r.timestamp, eventCount: r.eventCount }));
  return res.json({ ok: true, total: replays.length, replays });
}));

/* =====================================================================
 * 20. CONFIG SYNC
 * ===================================================================== */
app.post('/api/config/save', requireBoundDevice, wrap(async (req, res) => {
  const { config } = parse(z.object({ config: z.record(z.any()) }), req.body);
  const found = req.boundKey;
  const deviceId = makeDeviceId(found.iccid, found.meid);
  DB.configs.configs[deviceId] = { config, updatedAt: Date.now() };
  DB.saveConfigs();
  return res.json({ ok: true, msg: 'Đã lưu config' });
}));

app.post('/api/config/load', wrap(async (req, res) => {
  const { key } = parse(z.object({ key: S.key }), req.body);
  const found = findValidKey(key);
  const deviceId = found.iccid ? makeDeviceId(found.iccid, found.meid) : null;
  const entry = DB.configs.configs[deviceId];
  if (!entry) return res.json({ ok: true, config: null, msg: 'Chưa có config' });
  return res.json({ ok: true, config: entry.config, updatedAt: entry.updatedAt });
}));

/* =====================================================================
 * 21. HEALTH / METRICS / STATUS
 * ===================================================================== */
const startedAt = Date.now();
app.get('/health', (_req, res) => res.json({ ok: true, uptime: process.uptime(), version: '4.1.0' }));
app.get('/ready',  (_req, res) => res.json({ ok: true, dataDir: CONFIG.DATA_DIR, keys: DB.keys.keys.length }));
app.get('/ping',   (_req, res) => res.send('pong'));

app.get('/metrics', (_req, res) => {
  const K = DB.keys.keys;
  const now = Date.now();
  const lines = [
    '# HELP astra_keys_total Tổng số key',
    '# TYPE astra_keys_total gauge',
    `astra_keys_total ${K.length}`,
    `astra_keys_active ${K.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() > now).length}`,
    `astra_keys_bound ${K.filter(k => k.iccid && k.meid).length}`,
    `astra_matches_total ${DB.matches.matches.length}`,
    `astra_replays_total ${DB.replays.replays.length}`,
    `astra_modstates_total ${Object.keys(DB.modStates.states).length}`,
    `astra_uptime_seconds ${Math.floor(process.uptime())}`,
    `astra_memory_rss_bytes ${process.memoryUsage().rss}`,
  ];
  res.type('text/plain').send(lines.join('\n'));
});

app.get('/api/status', (_req, res) => {
  res.json({
    online: true, version: '4.1.0-ASTRA',
    totalKeys: DB.keys.keys.length,
    hardLockedKeys: DB.keys.keys.filter(k => k.hardLock).length,
    totalMatches: DB.matches.matches.length,
    totalReplays: DB.replays.replays.length,
    activeModStates: Object.keys(DB.modStates.states).length,
    uptime: Math.floor(process.uptime()),
    supportedGames: SUPPORTED_GAMES,
    modRegistry: MOD_PLAN_REQUIRED,
    serverTime: new Date().toISOString(),
  });
});

/* =====================================================================
 * 22. BACKGROUND JOBS
 * ===================================================================== */
setInterval(() => {
  const now = Date.now();
  const before = DB.keys.keys.length;
  const removed = DB.keys.keys.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() <= now);
  if (removed.length) {
    DB.keys.keys = DB.keys.keys.filter(k => !k.expiresAt || new Date(k.expiresAt).getTime() > now);
    DB._reindex();
    DB.saveKeys();
    logger.info({ removed: before - DB.keys.keys.length }, 'cleanup expired');
  }
}, 60 * 60 * 1000).unref();

setInterval(async () => {
  try {
    const fname = `auto_${Date.now()}.json`;
    const data = { timestamp: new Date().toISOString(), keys: DB.keys, matches: DB.matches, replays: DB.replays, configs: DB.configs, modStates: DB.modStates };
    await fsp.writeFile(path.join(CONFIG.BACKUP_DIR, fname), JSON.stringify(data), 'utf-8');
    const files = (await fsp.readdir(CONFIG.BACKUP_DIR)).filter(f => f.startsWith('auto_')).sort();
    while (files.length > 10) await fsp.unlink(path.join(CONFIG.BACKUP_DIR, files.shift()));
    logger.info({ file: fname }, 'auto-backup');
  } catch (e) { logger.error({ err: e.message }, 'auto-backup failed'); }
}, CONFIG.AUTO_BACKUP_H * 3600 * 1000).unref();

/* =====================================================================
 * 23. GRACEFUL SHUTDOWN (khai báo server TRƯỚC)
 * ===================================================================== */
let server = null;
let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info({ signal }, 'shutting down...');
  try {
    STORE.flushSync('keys', DB.keys);
    STORE.flushSync('matches', DB.matches);
    STORE.flushSync('replays', DB.replays);
    STORE.flushSync('configs', DB.configs);
    STORE.flushSync('modStates', DB.modStates);
    auditStream.end();
  } catch (e) { logger.error({ err: e.message }, 'flush on shutdown failed'); }

  if (server) {
    server.close(() => { logger.info('http closed'); process.exit(0); });
  } else {
    process.exit(0);
  }
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT',  () => shutdown('SIGINT'));
process.on('uncaughtException',  e => { logger.fatal({ err: e.message, stack: e.stack }, 'uncaught'); });
process.on('unhandledRejection', e => { logger.fatal({ err: String(e) }, 'unhandledRejection'); });

/* =====================================================================
 * 24. START
 * ===================================================================== */
server = app.listen(CONFIG.PORT, '0.0.0.0', () => {
  logger.info({
    port: CONFIG.PORT, env: CONFIG.NODE_ENV, version: '4.1.0',
    dataDir: CONFIG.DATA_DIR,
    keys: DB.keys.keys.length,
    matches: DB.matches.matches.length,
    replays: DB.replays.replays.length,
    modStates: Object.keys(DB.modStates.states).length,
    uptimeStart: new Date(startedAt).toISOString(),
  }, '🚀 ASTRA Server v4.1 started (Render-safe)');

  if (!process.env.ADMIN_SECRET || process.env.ADMIN_SECRET.includes('CHANGE_ME'))
    logger.warn('⚠️  Chưa set ADMIN_SECRET trên Render — secret đang là random, có thể đổi sau restart!');
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.includes('CHANGE_ME'))
    logger.warn('⚠️  Chưa set JWT_SECRET trên Render — secret đang là random, có thể đổi sau restart!');
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    logger.fatal({ port: CONFIG.PORT }, '❌ Port đã bị chiếm. Đổi PORT env hoặc kill process khác.');
  } else {
    logger.fatal({ err: err.message, stack: err.stack }, '❌ Server error');
  }
  process.exit(1);
});
