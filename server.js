'use strict';

/* =====================================================================
 *  ⚡ ASTRA SERVER v4.2 — ALL-IN-ONE (Backend + Web Dashboard)
 *  - Security: JWT + HMAC + nonce + timing-safe + helmet
 *  - Storage : atomic write + debounce + auto backup + graceful shutdown
 *  - Perf    : index Map O(1) + LRU nonce + gzip + compression
 *  - Observ  : pino logger + /health /ready /metrics + SSE realtime
 *  - Web UI  : Dashboard nhúng trong server.js (không cần file riêng)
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
 * 1. CONFIG
 * ===================================================================== */
const CONFIG = {
  PORT          : parseInt(process.env.PORT || '3000', 10),
  NODE_ENV      : process.env.NODE_ENV || 'development',
  ADMIN_SECRET  : process.env.ADMIN_SECRET || 'ASTRA_ADMIN_SECRET_CHANGE_ME',
  JWT_SECRET    : process.env.JWT_SECRET   || 'ASTRA_JWT_SECRET_CHANGE_ME',
  JWT_TTL       : process.env.JWT_TTL      || '2h',
  DATA_DIR      : process.env.DATA_DIR     || path.join(__dirname, 'data'),
  BACKUP_DIR    : process.env.BACKUP_DIR   || path.join(__dirname, 'backups'),
  LOG_LEVEL     : process.env.LOG_LEVEL    || 'info',
  MAX_KEYS      : parseInt(process.env.MAX_KEYS || '100000', 10),
  SAVE_DEBOUNCE : parseInt(process.env.SAVE_DEBOUNCE || '500', 10),
  AUTO_BACKUP_H : parseInt(process.env.AUTO_BACKUP_H || '6', 10),
};

if (CONFIG.NODE_ENV === 'production' &&
   (CONFIG.ADMIN_SECRET.includes('CHANGE_ME') || CONFIG.JWT_SECRET.includes('CHANGE_ME'))) {
  console.error('❌ [FATAL] Production phải đổi ADMIN_SECRET và JWT_SECRET');
  process.exit(1);
}

/* =====================================================================
 * 2. LOGGER
 * ===================================================================== */
const logger = pino({
  level: CONFIG.LOG_LEVEL,
  transport: CONFIG.NODE_ENV === 'development'
    ? { target: 'pino-pretty', options: { colorize: true, translateTime: 'HH:MM:ss' } }
    : undefined,
});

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
 * 6. JWT + NONCE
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
 * 7. EXPRESS APP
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
 * 8. VALIDATION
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
 * 9. RATE LIMITERS
 * ===================================================================== */
const rlIP     = rateLimit({ windowMs: 60_000, max: 200, standardHeaders: true, legacyHeaders: false });
const rlKey    = rateLimit({ windowMs: 60_000, max: 30, keyGenerator: req => req.body?.key || req.ip, message: { ok: false, msg: 'Quá nhiều lần thử (key)' } });
const rlInject = rateLimit({ windowMs: 60_000, max: 60, keyGenerator: req => req.body?.key || req.ip });
const rlAim    = rateLimit({ windowMs: 1_000,  max: 30, keyGenerator: req => req.body?.key || req.ip });
app.use(rlIP);

/* =====================================================================
 * 10. AUTH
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
 * 11. CONSTANTS
 * ===================================================================== */
const MOD_PLAN_REQUIRED = { aimbot: 'VIP', wallhack: 'PRO', speed: 'FREE', antiban: 'PRO', fly: 'VIP', norecoil: 'PRO', magicbullet: 'VIP' };
const PLAN_RANK = { FREE: 0, PRO: 1, VIP: 2 };
const SUPPORTED_GAMES = ['com.garena.game.kgvn','com.garena.game.lienquan','com.tencent.ig','com.dts.freefireth'];

/* =====================================================================
 * 12. SSE + EVENT BUS
 * ===================================================================== */
const SSE_CLIENTS = new Set();
const eventBus = {
  emit(type, data) {
    const payload = `event: ${type}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const c of SSE_CLIENTS) { try { c.res.write(payload); } catch { SSE_CLIENTS.delete(c); } }
  }
};
function broadcastKey(key, action, extra = {}) {
  eventBus.emit('key-update', {
    key: key.key, plan: key.plan, used: key.used,
    bound: !!(key.iccid && key.meid), deviceName: key.deviceName,
    deviceId: key.iccid ? makeDeviceId(key.iccid, key.meid) : null,
    hardLock: !!key.hardLock, expiresAt: key.expiresAt, action, ...extra, ts: Date.now(),
  });
}
function broadcastDevice(deviceId, state, deviceName) {
  eventBus.emit('mod-update', { deviceId, deviceName, state, ts: Date.now() });
}
function broadcastLog(level, msg, meta = {}) {
  eventBus.emit('log', { level, msg, ...meta, ts: Date.now() });
}

/* =====================================================================
 * 13. DASHBOARD HTML (nhúng trực tiếp)
 * ===================================================================== */
const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ASTRA Admin Dashboard v4.2</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#0a0e1a;--panel:#121829;--panel2:#1a2235;--border:#232d44;--text:#e6edf7;--muted:#7d8aa3;--accent:#00d4ff;--green:#10b981;--red:#ef4444;--yellow:#f59e0b;--purple:#a855f7}
body{font-family:'SF Pro Display','Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh;background-image:radial-gradient(circle at 15% 0%,rgba(0,212,255,.08),transparent 40%),radial-gradient(circle at 85% 100%,rgba(124,58,237,.08),transparent 40%)}
.header{background:linear-gradient(180deg,rgba(18,24,41,.98),rgba(18,24,41,.85));backdrop-filter:blur(12px);border-bottom:1px solid var(--border);padding:14px 24px;display:flex;align-items:center;gap:20px;position:sticky;top:0;z-index:100;flex-wrap:wrap}
.logo{font-size:20px;font-weight:800;letter-spacing:.5px;background:linear-gradient(135deg,var(--accent),var(--purple));-webkit-background-clip:text;background-clip:text;color:transparent}
.logo small{font-size:11px;color:var(--muted);-webkit-text-fill-color:var(--muted);margin-left:8px;font-weight:500}
.status-dot{width:8px;height:8px;border-radius:50%;background:var(--red);display:inline-block;margin-right:6px}
.status-dot.on{background:var(--green);box-shadow:0 0 10px var(--green);animation:pulse 2s infinite}
@keyframes pulse{50%{opacity:.5}}
.login-box{margin-left:auto;display:flex;gap:8px;align-items:center}
.login-box input{background:var(--panel2);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;font-size:13px;width:220px}
.login-box input:focus{outline:none;border-color:var(--accent)}
.btn{background:linear-gradient(135deg,var(--accent),#0099cc);color:#000;border:none;padding:8px 16px;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer;transition:all .2s}
.btn:hover{transform:translateY(-1px);box-shadow:0 4px 20px rgba(0,212,255,.4)}
.btn.danger{background:linear-gradient(135deg,#ef4444,#b91c1c);color:#fff}
.btn.small{padding:5px 10px;font-size:11px}
.btn.ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
.container{max-width:1600px;margin:0 auto;padding:24px}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin-bottom:24px}
.stat-card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px;position:relative;overflow:hidden}
.stat-card::before{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--accent),var(--purple))}
.stat-label{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;margin-bottom:8px}
.stat-value{font-size:26px;font-weight:800}
.stat-value.green{color:var(--green)}.stat-value.cyan{color:var(--accent)}.stat-value.purple{color:var(--purple)}
.stat-sub{font-size:11px;color:var(--muted);margin-top:4px}
.tabs{display:flex;gap:4px;margin-bottom:20px;border-bottom:1px solid var(--border);overflow-x:auto}
.tab{padding:12px 20px;background:none;border:none;color:var(--muted);font-size:13px;font-weight:600;cursor:pointer;border-bottom:2px solid transparent;transition:all .2s;white-space:nowrap}
.tab.active{color:var(--accent);border-bottom-color:var(--accent)}
.tab:hover{color:var(--text)}
.tab-content{display:none}.tab-content.active{display:block}
.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:14px;background:var(--panel);border:1px solid var(--border);border-radius:12px;margin-bottom:16px}
.toolbar select,.toolbar input{background:var(--panel2);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;font-size:12px}
.toolbar select:focus,.toolbar input:focus{outline:none;border-color:var(--accent)}
.device-grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fill,minmax(380px,1fr))}
.device-card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:18px;transition:all .2s;position:relative}
.device-card:hover{border-color:var(--accent);transform:translateY(-2px);box-shadow:0 8px 32px rgba(0,212,255,.1)}
.device-card.online{border-color:rgba(16,185,129,.4)}
.device-card.online::after{content:'';position:absolute;top:14px;right:14px;width:10px;height:10px;border-radius:50%;background:var(--green);box-shadow:0 0 12px var(--green)}
.device-head{display:flex;align-items:start;justify-content:space-between;margin-bottom:12px;gap:8px}
.device-name{font-size:16px;font-weight:700;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.plan-badge{font-size:10px;padding:3px 8px;border-radius:6px;font-weight:700;letter-spacing:.5px}
.plan-VIP{background:rgba(168,85,247,.15);color:var(--purple);border:1px solid rgba(168,85,247,.3)}
.plan-PRO{background:rgba(0,212,255,.15);color:var(--accent);border:1px solid rgba(0,212,255,.3)}
.plan-FREE{background:rgba(125,138,163,.15);color:var(--muted);border:1px solid rgba(125,138,163,.3)}
.device-info{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:14px;font-size:11px}
.info-row{display:flex;flex-direction:column;gap:2px}
.info-label{color:var(--muted);text-transform:uppercase;letter-spacing:.5px;font-size:9px}
.info-value{color:var(--text);font-family:'SF Mono',Menlo,monospace;word-break:break-all}
.stats-mini{display:flex;gap:14px;margin-bottom:14px;padding:10px;background:var(--panel2);border-radius:8px}
.stat-mini-item{flex:1;text-align:center}
.stat-mini-value{font-size:16px;font-weight:700;color:var(--accent)}
.stat-mini-label{font-size:9px;color:var(--muted);text-transform:uppercase;margin-top:2px}
.mods-section{border-top:1px solid var(--border);padding-top:14px;margin-top:14px}
.mods-title{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;margin-bottom:10px}
.mods-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:8px}
.mod-toggle{display:flex;align-items:center;justify-content:space-between;padding:8px 10px;background:var(--panel2);border-radius:8px;cursor:pointer;transition:all .15s;border:1px solid transparent}
.mod-toggle:hover{border-color:var(--border)}
.mod-toggle.on{background:rgba(16,185,129,.1);border-color:rgba(16,185,129,.3)}
.mod-toggle.locked{opacity:.4;cursor:not-allowed}
.mod-name{font-size:11px;font-weight:600}
.mod-toggle.on .mod-name{color:var(--green)}
.switch{width:32px;height:18px;background:var(--border);border-radius:9px;position:relative;transition:all .2s;flex-shrink:0}
.switch::after{content:'';position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:all .2s}
.mod-toggle.on .switch{background:var(--green)}
.mod-toggle.on .switch::after{left:16px}
.device-actions{display:flex;gap:6px;margin-top:12px;flex-wrap:wrap}
table{width:100%;border-collapse:collapse;background:var(--panel);border-radius:12px;overflow:hidden}
th,td{padding:10px 14px;text-align:left;font-size:12px;border-bottom:1px solid var(--border)}
th{background:var(--panel2);color:var(--muted);text-transform:uppercase;letter-spacing:.5px;font-size:10px;font-weight:600}
tr:hover td{background:var(--panel2)}
.log-panel{background:#000;border:1px solid var(--border);border-radius:12px;padding:14px;font-family:'SF Mono',Menlo,monospace;font-size:11px;height:500px;overflow-y:auto;line-height:1.6}
.log-line{margin-bottom:2px}
.log-time{color:var(--muted)}
.log-info{color:var(--accent)}
.log-warn{color:var(--yellow)}
.log-error{color:var(--red)}
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.7);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;z-index:1000;padding:20px}
.modal-bg.show{display:flex}
.modal{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:24px;min-width:400px;max-width:90vw;max-height:90vh;overflow-y:auto}
.modal h3{margin-bottom:16px;font-size:16px}
.form-group{margin-bottom:14px}
.form-group label{display:block;font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:6px}
.form-group input,.form-group select{width:100%;background:var(--panel2);border:1px solid var(--border);color:var(--text);padding:10px 12px;border-radius:8px;font-size:13px}
.form-group input:focus,.form-group select:focus{outline:none;border-color:var(--accent)}
.empty{text-align:center;padding:60px 20px;color:var(--muted)}
.empty-icon{font-size:48px;margin-bottom:12px;opacity:.5}
.toast{position:fixed;bottom:24px;right:24px;background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:14px 18px;font-size:13px;z-index:2000;transform:translateX(400px);transition:transform .3s;box-shadow:0 8px 32px rgba(0,0,0,.4);max-width:340px}
.toast.show{transform:translateX(0)}
.toast.success{border-left:3px solid var(--green)}
.toast.error{border-left:3px solid var(--red)}
.toast.warn{border-left:3px solid var(--yellow)}
@media(max-width:768px){.device-grid{grid-template-columns:1fr}.stats-grid{grid-template-columns:repeat(2,1fr)}.login-box input{width:140px}.device-info{grid-template-columns:1fr}}
</style>
</head>
<body>

<div class="header">
  <div class="logo">⚡ ASTRA <small>v4.2 ADMIN</small></div>
  <div id="connStatus"><span class="status-dot"></span><span style="font-size:12px;color:var(--muted);">Offline</span></div>
  <div class="login-box">
    <input type="password" id="adminSecret" placeholder="Admin secret..." onkeydown="if(event.key==='Enter')connect()">
    <button class="btn" onclick="connect()">Kết nối</button>
  </div>
</div>

<div class="container" id="mainContent" style="display:none;">
  <div class="stats-grid">
    <div class="stat-card"><div class="stat-label">Tổng Keys</div><div class="stat-value cyan" id="s-keys">-</div><div class="stat-sub" id="s-keys-sub">-</div></div>
    <div class="stat-card"><div class="stat-label">Đang Active</div><div class="stat-value green" id="s-active">-</div><div class="stat-sub" id="s-active-sub">-</div></div>
    <div class="stat-card"><div class="stat-label">Thiết bị Bound</div><div class="stat-value purple" id="s-bound">-</div><div class="stat-sub" id="s-bound-sub">-</div></div>
    <div class="stat-card"><div class="stat-label">🟢 Online</div><div class="stat-value green" id="s-online">-</div><div class="stat-sub">5 phút gần đây</div></div>
    <div class="stat-card"><div class="stat-label">Trận đấu</div><div class="stat-value" id="s-matches">-</div><div class="stat-sub" id="s-replays">- replays</div></div>
    <div class="stat-card"><div class="stat-label">Uptime</div><div class="stat-value" id="s-uptime">-</div><div class="stat-sub" id="s-mem">- MB</div></div>
  </div>

  <div class="tabs">
    <button class="tab active" data-tab="devices">📱 Thiết bị</button>
    <button class="tab" data-tab="keys">🔑 Quản lý Keys</button>
    <button class="tab" data-tab="logs">📜 Logs</button>
  </div>

  <div class="tab-content active" id="tab-devices">
    <div class="toolbar">
      <input type="text" id="searchDevice" placeholder="🔍 Tìm thiết bị..." oninput="renderDevices()" style="flex:1;min-width:200px">
      <select id="filterDevice" onchange="renderDevices()">
        <option value="all">Tất cả</option>
        <option value="online">🟢 Online</option>
        <option value="bound">Đã bind</option>
      </select>
      <button class="btn ghost small" onclick="loadDevices()">🔄 Làm mới</button>
    </div>
    <div class="device-grid" id="deviceGrid"></div>
  </div>

  <div class="tab-content" id="tab-keys">
    <div class="toolbar">
      <button class="btn" onclick="showGenKeys()">➕ Tạo keys</button>
      <select id="filterKey" onchange="loadKeys()">
        <option value="">Tất cả</option>
        <option value="active">Active</option>
        <option value="expired">Hết hạn</option>
        <option value="bound">Đã bind</option>
        <option value="unbound">Chưa bind</option>
        <option value="hardlock">Hardlock</option>
      </select>
      <button class="btn ghost small" onclick="loadKeys()">🔄 Làm mới</button>
      <span style="margin-left:auto;font-size:12px;color:var(--muted)" id="keyCount"></span>
    </div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr>
          <th>Key</th><th>Plan</th><th>Thiết bị</th><th>Hết hạn</th><th>Còn lại</th><th>Đổi</th><th>Lock</th><th>Hành động</th>
        </tr></thead>
        <tbody id="keysBody"></tbody>
      </table>
    </div>
  </div>

  <div class="tab-content" id="tab-logs">
    <div class="toolbar">
      <button class="btn ghost small" onclick="document.getElementById('logPanel').innerHTML=''">🗑️ Xóa log</button>
      <span style="margin-left:auto;font-size:12px;color:var(--muted)">Real-time stream</span>
    </div>
    <div class="log-panel" id="logPanel"></div>
  </div>
</div>

<div class="modal-bg" id="modalGenKeys">
  <div class="modal">
    <h3>➕ Tạo Keys Mới</h3>
    <div class="form-group"><label>Số lượng</label><input type="number" id="genCount" value="10" min="1" max="500"></div>
    <div class="form-group"><label>Plan</label>
      <select id="genPlan"><option>VIP</option><option>PRO</option><option>FREE</option><option>CUSTOM</option></select>
    </div>
    <div class="form-group"><label>Thời hạn (ngày)</label><input type="number" id="genDuration" value="30" min="1"></div>
    <div class="form-group"><label>Prefix</label><input type="text" id="genPrefix" value="ASTRA" maxlength="16"></div>
    <div class="form-group"><label><input type="checkbox" id="genHardLock" checked style="width:auto;margin-right:8px"> Hardlock (không cho đổi thiết bị)</label></div>
    <div class="form-group" id="genMaxChangesGroup" style="display:none"><label>Max đổi thiết bị</label><input type="number" id="genMaxChanges" value="3" min="0"></div>
    <div style="display:flex;gap:8px;justify-content:flex-end">
      <button class="btn ghost" onclick="closeModal('modalGenKeys')">Hủy</button>
      <button class="btn" onclick="doGenKeys()">Tạo</button>
    </div>
  </div>
</div>

<div class="modal-bg" id="modalGenResult">
  <div class="modal">
    <h3>✅ Keys đã tạo</h3>
    <div class="form-group"><textarea id="genResult" readonly style="width:100%;height:200px;background:var(--panel2);border:1px solid var(--border);color:var(--text);padding:12px;border-radius:8px;font-family:monospace;font-size:12px"></textarea></div>
    <div style="display:flex;gap:8px;justify-content:flex-end">
      <button class="btn" onclick="copyGenResult()">📋 Copy</button>
      <button class="btn ghost" onclick="closeModal('modalGenResult')">Đóng</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let ADMIN = '';
let DEVICES = [];
let KEYS = [];
let SSE = null;
let MOD_PLAN_REQUIRED = {};
let PLAN_RANK = { FREE: 0, PRO: 1, VIP: 2 };
const MOD_LABELS = { aimbot:'Aimbot', wallhack:'Wallhack', speed:'Speed', antiban:'AntiBan', fly:'Fly', norecoil:'NoRecoil', magicbullet:'MagicBullet' };

document.querySelectorAll('.tab').forEach(t => {
  t.onclick = () => {
    document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(x => x.classList.remove('active'));
    t.classList.add('active');
    document.getElementById('tab-' + t.dataset.tab).classList.add('active');
    if (t.dataset.tab === 'keys') loadKeys();
  };
});

async function api(path, body = {}) {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Admin-Secret': ADMIN },
    body: JSON.stringify({ adminSecret: ADMIN, ...body })
  });
  const j = await r.json();
  if (!j.ok) throw new Error(j.msg || 'Lỗi');
  return j;
}

async function connect() {
  const secret = document.getElementById('adminSecret').value.trim();
  if (!secret) return toast('Nhập admin secret', 'error');
  ADMIN = secret;
  try {
    const r = await api('/api/admin/realtime-stats');
    document.getElementById('mainContent').style.display = 'block';
    updateStats(r.stats);
    document.getElementById('connStatus').innerHTML = '<span class="status-dot on"></span><span style="font-size:12px;color:var(--green);">Online</span>';
    toast('Đã kết nối', 'success');
    localStorage.setItem('astra_admin', secret);
    startSSE();
    refreshAll();
    setInterval(loadStats, 5000);
  } catch (e) {
    toast('Sai secret: ' + e.message, 'error');
  }
}

function startSSE() {
  if (SSE) SSE.close();
  SSE = new EventSource('/api/stream');
  SSE.addEventListener('hello', e => console.log('SSE connected', JSON.parse(e.data)));
  SSE.addEventListener('log', e => {
    const d = JSON.parse(e.data);
    addLog(d.level || 'info', d.msg, d.ts);
  });
  SSE.addEventListener('key-update', () => { loadDevices(); loadStats(); });
  SSE.addEventListener('mod-update', e => {
    const d = JSON.parse(e.data);
    const dev = DEVICES.find(x => x.deviceId === d.deviceId);
    if (dev && d.state) { dev.mods = { ...d.state, version: d.state.version, lastUpdate: d.state.lastUpdate, configs: d.state.configs || {} }; renderDevices(); }
  });
  SSE.addEventListener('force-inject', e => {
    const d = JSON.parse(e.data);
    toast('🎯 Force inject gửi tới ' + d.deviceId.slice(0, 8) + '...', 'success');
  });
  SSE.onerror = () => {
    document.getElementById('connStatus').innerHTML = '<span class="status-dot"></span><span style="font-size:12px;color:var(--muted);">Reconnecting...</span>';
  };
  SSE.onopen = () => {
    document.getElementById('connStatus').innerHTML = '<span class="status-dot on"></span><span style="font-size:12px;color:var(--green);">Online</span>';
  };
}

async function loadStats() {
  try { const r = await api('/api/admin/realtime-stats'); updateStats(r.stats); } catch {}
}
function updateStats(s) {
  if (!s) return;
  document.getElementById('s-keys').textContent = s.keys;
  document.getElementById('s-keys-sub').textContent = (s.keys - s.bound) + ' chưa bind';
  document.getElementById('s-active').textContent = s.active;
  document.getElementById('s-active-sub').textContent = ((s.keys ? (s.active / s.keys * 100) : 0)).toFixed(0) + '% active';
  document.getElementById('s-bound').textContent = s.bound;
  document.getElementById('s-bound-sub').textContent = (s.keys - s.bound) + ' chưa bind';
  document.getElementById('s-online').textContent = s.onlineDevices;
  document.getElementById('s-matches').textContent = s.totalMatches;
  document.getElementById('s-replays').textContent = s.totalReplays + ' replays';
  const up = s.uptime;
  const h = Math.floor(up / 3600), m = Math.floor((up % 3600) / 60);
  document.getElementById('s-uptime').textContent = h + 'h' + m + 'm';
  document.getElementById('s-mem').textContent = s.memoryMB + ' MB';
}

async function loadDevices() {
  try {
    const r = await api('/api/admin/devices');
    DEVICES = r.devices;
    renderDevices();
  } catch (e) { console.error(e); }
}
function renderDevices() {
  const grid = document.getElementById('deviceGrid');
  const q = document.getElementById('searchDevice').value.toLowerCase();
  const filter = document.getElementById('filterDevice').value;
  let list = DEVICES;
  if (q) list = list.filter(d => (d.deviceName || '').toLowerCase().includes(q) || d.key.toLowerCase().includes(q) || d.deviceId.toLowerCase().includes(q));
  if (filter === 'online') list = list.filter(d => d.online);
  if (filter === 'bound') list = list.filter(d => d.deviceName);

  if (!list.length) {
    grid.innerHTML = '<div class="empty" style="grid-column:1/-1"><div class="empty-icon">📱</div><p>Chưa có thiết bị nào. Thiết bị cần register-device trước.</p></div>';
    return;
  }

  grid.innerHTML = list.map(d => {
    const mods = d.mods || {};
    const userRank = PLAN_RANK[d.plan] ?? 0;
    const modToggles = Object.keys(MOD_LABELS).map(mid => {
      const on = !!mods[mid];
      const required = MOD_PLAN_REQUIRED[mid] || 'FREE';
      const locked = userRank < (PLAN_RANK[required] ?? 0);
      return \`<div class="mod-toggle \${on ? 'on' : ''} \${locked ? 'locked' : ''}" onclick="\${locked ? '' : \`toggleMod('\${d.deviceId}','\${mid}',\${!on})\`}">
                <span class="mod-name">\${MOD_LABELS[mid]}\${locked ? ' 🔒' : ''}</span>
                <span class="switch"></span>
              </div>\`;
    }).join('');

    return \`<div class="device-card \${d.online ? 'online' : ''}">
      <div class="device-head">
        <div>
          <div class="device-name">\${escapeHtml(d.deviceName || 'Unknown')} <span class="plan-badge plan-\${d.plan}">\${d.plan}</span></div>
          <div style="font-size:11px;color:var(--muted);margin-top:4px">ID: \${d.deviceId.slice(0,12)}... \${d.hardLock ? '🔒' : ''}</div>
        </div>
      </div>
      <div class="device-info">
        <div class="info-row"><span class="info-label">ICCID</span><span class="info-value">\${d.iccidMasked || '-'}</span></div>
        <div class="info-row"><span class="info-label">MEID</span><span class="info-value">\${d.meidMasked || '-'}</span></div>
        <div class="info-row"><span class="info-label">Hết hạn</span><span class="info-value">\${d.remainDays != null ? d.remainDays + ' ngày' : 'N/A'}</span></div>
        <div class="info-row"><span class="info-label">Đổi thiết bị</span><span class="info-value">\${d.changeCount}/\${d.maxChanges}</span></div>
      </div>
      <div class="stats-mini">
        <div class="stat-mini-item"><div class="stat-mini-value">\${d.stats.matches}</div><div class="stat-mini-label">Trận</div></div>
        <div class="stat-mini-item"><div class="stat-mini-value">\${d.stats.kills}</div><div class="stat-mini-label">Kills</div></div>
        <div class="stat-mini-item"><div class="stat-mini-value">\${d.stats.wins}</div><div class="stat-mini-label">Wins</div></div>
        <div class="stat-mini-item"><div class="stat-mini-value">\${d.stats.kd}</div><div class="stat-mini-label">K/D</div></div>
      </div>
      <div class="mods-section">
        <div class="mods-title">🕹️ Mod Controls \${mods.version ? '· v' + mods.version : ''}</div>
        <div class="mods-grid">\${modToggles}</div>
      </div>
      <div class="device-actions">
        <button class="btn small" onclick="forceInject('\${d.deviceId}')">🎯 Force Inject</button>
        <button class="btn small ghost" onclick="unbindDevice('\${d.key}')">🔓 Unbind</button>
        <button class="btn small danger" onclick="toggleHardLock('\${d.key}', \${!d.hardLock})">\${d.hardLock ? '🔓 Bỏ lock' : '🔒 Lock'}</button>
      </div>
    </div>\`;
  }).join('');
}

async function toggleMod(deviceId, modId, enabled) {
  try {
    await api('/api/admin/force-mod', { deviceId, modId, enabled });
    toast(\`\${enabled ? 'Bật' : 'Tắt'} \${MOD_LABELS[modId]} OK\`, 'success');
    loadDevices();
  } catch (e) { toast(e.message, 'error'); }
}
async function forceInject(deviceId) {
  const game = prompt('Game package:\\n1. com.garena.game.kgvn\\n2. com.garena.game.lienquan\\n3. com.tencent.ig\\n4. com.dts.freefireth', 'com.garena.game.kgvn');
  if (!game) return;
  try { await api('/api/admin/force-inject', { deviceId, game }); toast('Đã gửi lệnh inject', 'success'); }
  catch (e) { toast(e.message, 'error'); }
}
async function unbindDevice(key) {
  if (!confirm('Unbind thiết bị này?')) return;
  try { await api('/api/unbind', { key }); toast('Đã unbind', 'success'); loadDevices(); }
  catch (e) { toast(e.message, 'error'); }
}
async function toggleHardLock(key, hardLock) {
  try { await api('/api/admin/set-hardlock', { key, hardLock }); toast(\`\${hardLock ? 'Bật' : 'Tắt'} hardlock\`, 'success'); loadDevices(); }
  catch (e) { toast(e.message, 'error'); }
}

async function loadKeys() {
  try {
    const filter = document.getElementById('filterKey').value;
    const r = await api('/api/admin/list-keys', { filter: filter || undefined });
    KEYS = r.keys;
    document.getElementById('keyCount').textContent = r.total + ' keys';
    renderKeys();
  } catch (e) { console.error(e); }
}
function renderKeys() {
  const body = document.getElementById('keysBody');
  if (!KEYS.length) { body.innerHTML = '<tr><td colspan="8" style="text-align:center;padding:40px;color:var(--muted)">Không có key</td></tr>'; return; }
  body.innerHTML = KEYS.map(k => \`
    <tr>
      <td><code style="font-family:monospace;color:var(--accent)">\${k.key}</code></td>
      <td><span class="plan-badge plan-\${k.plan}">\${k.plan}</span></td>
      <td>\${k.bound ? escapeHtml(k.deviceName || 'Unknown') : '<span style="color:var(--muted)">Chưa bind</span>'}</td>
      <td>\${k.expiresAt ? new Date(k.expiresAt).toLocaleDateString('vi') : '-'}</td>
      <td>\${k.remainDays != null ? k.remainDays + 'd' : '-'}</td>
      <td>\${k.changeCount}/\${k.maxChanges}</td>
      <td>\${k.hardLock ? '🔒' : ''}</td>
      <td>
        <button class="btn small ghost" onclick="toggleHardLock('\${k.key}',\${!k.hardLock})">\${k.hardLock ? '🔓' : '🔒'}</button>
        \${k.bound ? \`<button class="btn small ghost" onclick="unbindDevice('\${k.key}')">Unbind</button>\` : ''}
        <button class="btn small danger" onclick="deleteKey('\${k.key}')">Xóa</button>
      </td>
    </tr>
  \`).join('');
}
async function deleteKey(key) {
  if (!confirm('Xóa key ' + key + '?')) return;
  try { await api('/api/admin/delete-keys', { keys: [key] }); toast('Đã xóa', 'success'); loadKeys(); }
  catch (e) { toast(e.message, 'error'); }
}
function showGenKeys() { document.getElementById('modalGenKeys').classList.add('show'); }
document.getElementById('genHardLock').onchange = e => {
  document.getElementById('genMaxChangesGroup').style.display = e.target.checked ? 'none' : 'block';
};
async function doGenKeys() {
  try {
    const count = +document.getElementById('genCount').value;
    const plan = document.getElementById('genPlan').value;
    const durationDays = +document.getElementById('genDuration').value;
    const prefix = document.getElementById('genPrefix').value;
    const hardLock = document.getElementById('genHardLock').checked;
    const maxChanges = +document.getElementById('genMaxChanges').value;
    const r = await api('/api/admin/gen-keys', { count, plan, durationDays, prefix, hardLock, maxChanges });
    closeModal('modalGenKeys');
    document.getElementById('genResult').value = r.keys.join('\\n');
    document.getElementById('modalGenResult').classList.add('show');
    toast('Tạo ' + r.count + ' keys', 'success');
    loadKeys();
  } catch (e) { toast(e.message, 'error'); }
}
function copyGenResult() {
  const t = document.getElementById('genResult');
  t.select(); document.execCommand('copy');
  toast('Đã copy', 'success');
}

function addLog(level, msg, ts) {
  const panel = document.getElementById('logPanel');
  const t = new Date(ts || Date.now()).toLocaleTimeString('vi');
  const div = document.createElement('div');
  div.className = 'log-line';
  div.innerHTML = \`<span class="log-time">[\${t}]</span> <span class="log-\${level}">\${escapeHtml(msg)}</span>\`;
  panel.appendChild(div);
  panel.scrollTop = panel.scrollHeight;
  while (panel.children.length > 500) panel.removeChild(panel.firstChild);
}

function escapeHtml(s) { return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function toast(msg, type = 'success') {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = 'toast show ' + type;
  setTimeout(() => t.classList.remove('show'), 3000);
}
function closeModal(id) { document.getElementById(id).classList.remove('show'); }

async function refreshAll() {
  try {
    const meta = await fetch('/api/status').then(r => r.json());
    MOD_PLAN_REQUIRED = meta.modRegistry || {};
    loadDevices();
    loadStats();
  } catch {}
}

window.addEventListener('load', () => {
  const saved = localStorage.getItem('astra_admin');
  if (saved) { document.getElementById('adminSecret').value = saved; connect(); }
});
</script>
</body>
</html>`;

app.get('/', (_req, res) => res.type('html').send(DASHBOARD_HTML));
app.get('/admin', (_req, res) => res.type('html').send(DASHBOARD_HTML));

app.get('/api/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  const client = { id: crypto.randomBytes(6).toString('hex'), res };
  SSE_CLIENTS.add(client);
  res.write(`event: hello\ndata: ${JSON.stringify({ id: client.id, ts: Date.now() })}\n\n`);
  const hb = setInterval(() => { try { res.write(': ping\n\n'); } catch {} }, 25000);
  hb.unref?.();
  req.on('close', () => { clearInterval(hb); SSE_CLIENTS.delete(client); });
});

/* =====================================================================
 * 14. KEY / DEVICE ROUTES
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
  broadcastKey(found, 'check');
  broadcastLog('info', `Check key ${found.key} (${found.plan})`);

  return res.json({
    ok: true, msg: 'OK',
    expire: new Date(found.expiresAt).getTime(),
    plan: found.plan, jwt: jwtToken,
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
    key: S.key, iccid: S.iccid, meid: S.meid,
    deviceName: S.deviceName, hwid: z.string().optional(),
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

  broadcastKey(found, 'register');
  broadcastLog('info', `${found.deviceName} đăng ký ↔ ${found.key}`);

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

  broadcastKey(found, 'change-device');
  broadcastLog('warn', `${found.key} đổi thiết bị`);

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

  broadcastKey(found, 'unbind');
  broadcastLog('warn', `Unbind ${found.key}`);
  auditLog('UNBIND', { ip: req.ip, key: found.key, wasHardLock });

  return res.json({ ok: true, msg: 'Đã unbind', oldDeviceId, wasHardLock, hardLock: !!found.hardLock });
}));

/* =====================================================================
 * 15. ADMIN ROUTES
 * ===================================================================== */
app.post('/api/admin/set-hardlock', requireAdmin, wrap(async (req, res) => {
  const { key, hardLock } = parse(z.object({ key: S.key, hardLock: z.boolean() }), req.body);
  const found = findValidKey(key);
  const old = !!found.hardLock;
  found.hardLock = hardLock;
  found.history.push({ action: 'SET_HARDLOCK', from: old, to: hardLock, at: new Date().toISOString() });
  DB.saveKeys();
  broadcastKey(found, 'hardlock');
  broadcastLog('warn', `${hardLock ? 'Bật' : 'Tắt'} hardlock ${found.key}`);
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
  broadcastLog('info', `Tạo ${newKeys.length} key ${body.plan}`);
  return res.json({ ok: true, msg: `Tạo ${newKeys.length} key`, count: newKeys.length, keys: newKeys.map(k => k.key) });
}));

app.post('/api/admin/delete-keys', requireAdmin, wrap(async (req, res) => {
  const { keys } = parse(z.object({ keys: z.array(z.string()).min(1).max(500) }), req.body);
  const removed = [];
  for (const k of keys) if (DB.removeKey(k)) removed.push(k);
  auditLog('DELETE_KEYS', { ip: req.ip, count: removed.length });
  broadcastLog('warn', `Xóa ${removed.length} key`);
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
    timestamp: new Date().toISOString(), version: '4.2.0',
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

app.post('/api/admin/devices', requireAdmin, wrap(async (_req, res) => {
  const now = Date.now();
  const devices = [];
  for (const k of DB.keys.keys) {
    if (!k.iccid || !k.meid) continue;
    const deviceId = makeDeviceId(k.iccid, k.meid);
    const state = DB.modStates.states[deviceId] || null;
    const matches = DB.matches.matches.filter(m => m.deviceId === deviceId);
    const totalKills = matches.reduce((s, m) => s + m.kills, 0);
    const totalDeaths = matches.reduce((s, m) => s + m.deaths, 0);
    const wins = matches.filter(m => m.result === 'win').length;
    devices.push({
      deviceId, deviceName: k.deviceName || 'Unknown', plan: k.plan,
      iccidMasked: k.iccid.slice(0, 4) + '****' + k.iccid.slice(-4),
      meidMasked: k.meid.slice(0, 4) + '****' + k.meid.slice(-4),
      hardLock: !!k.hardLock, registeredAt: k.registeredAt, expiresAt: k.expiresAt,
      remainDays: k.expiresAt ? Math.max(0, Math.ceil((new Date(k.expiresAt).getTime() - now) / 86400000)) : null,
      changeCount: k.changeCount || 0, maxChanges: k.maxChanges, key: k.key,
      mods: state ? {
        aimbot: !!state.aimbot, wallhack: !!state.wallhack, speed: !!state.speed,
        antiban: !!state.antiban, fly: !!state.fly, norecoil: !!state.norecoil,
        magicbullet: !!state.magicbullet,
        version: state.version || 0, lastUpdate: state.lastUpdate || null, configs: state.configs || {},
      } : null,
      stats: { matches: matches.length, kills: totalKills, wins, kd: matches.length ? +(totalKills / Math.max(1, totalDeaths)).toFixed(2) : 0 },
      online: !!(state && state.lastUpdate && (now - state.lastUpdate < 5 * 60 * 1000)),
    });
  }
  devices.sort((a, b) => (b.online - a.online) || (new Date(b.registeredAt || 0) - new Date(a.registeredAt || 0)));
  return res.json({ ok: true, total: devices.length, devices });
}));

app.post('/api/admin/force-mod', requireAdmin, wrap(async (req, res) => {
  const { deviceId, modId, enabled, config } = parse(z.object({
    deviceId: z.string().min(8).max(64), modId: S.modId, enabled: z.boolean(), config: z.record(z.any()).optional(),
  }), req.body);
  const state = getModState(deviceId);
  state[modId] = enabled;
  if (config) state.configs[modId] = config;
  state.version++;
  state.lastUpdate = Date.now();
  DB.saveModStates();
  const entry = [...DB.deviceIndex.entries()].find(([, k]) => makeDeviceId(k.iccid, k.meid) === deviceId);
  const deviceName = entry?.[1]?.deviceName || 'Unknown';
  broadcastDevice(deviceId, state, deviceName);
  broadcastLog('info', `Admin ${enabled ? 'bật' : 'tắt'} ${modId} → ${deviceName}`);
  auditLog('ADMIN_FORCE_MOD', { ip: req.ip, deviceId, modId, enabled });
  return res.json({ ok: true, msg: `Đã ${enabled ? 'bật' : 'tắt'} ${modId}`, deviceId, modId, enabled, version: state.version });
}));

app.post('/api/admin/force-inject', requireAdmin, wrap(async (req, res) => {
  const { deviceId, game } = parse(z.object({ deviceId: z.string().min(8).max(64), game: S.game }), req.body);
  const state = getModState(deviceId);
  const activeMods = Object.keys(MOD_PLAN_REQUIRED).filter(m => state[m] === true);
  if (!activeMods.length) throw new HttpError(400, 'Thiết bị chưa bật mod nào');
  const config = Object.fromEntries(activeMods.map(m => [m, state.configs[m] || {}]));
  const payload = { sid: crypto.randomBytes(16).toString('hex'), game, mods: activeMods, config, deviceId, ts: Date.now() };
  payload.sig = crypto.createHmac('sha256', CONFIG.ADMIN_SECRET).update(JSON.stringify(payload)).digest('hex').substring(0, 16);
  eventBus.emit('force-inject', { deviceId, payload: Buffer.from(JSON.stringify(payload)).toString('base64'), ts: Date.now() });
  broadcastLog('info', `Force inject → ${deviceId.slice(0, 8)}... (${game})`);
  auditLog('ADMIN_FORCE_INJECT', { ip: req.ip, deviceId, game });
  return res.json({ ok: true, msg: 'Đã gửi lệnh inject', payload });
}));

app.post('/api/admin/realtime-stats', requireAdmin, wrap(async (_req, res) => {
  const now = Date.now();
  const K = DB.keys.keys;
  const online = Object.entries(DB.modStates.states).filter(([, s]) => s.lastUpdate && now - s.lastUpdate < 5 * 60 * 1000).length;
  return res.json({
    ok: true,
    stats: {
      keys: K.length,
      active: K.filter(k => k.expiresAt && new Date(k.expiresAt).getTime() > now).length,
      bound: K.filter(k => k.iccid && k.meid).length,
      onlineDevices: online,
      totalMatches: DB.matches.matches.length,
      totalReplays: DB.replays.replays.length,
      sseClients: SSE_CLIENTS.size,
      uptime: Math.floor(process.uptime()),
      memoryMB: +(process.memoryUsage().rss / 1048576).toFixed(1),
    },
  });
}));

/* =====================================================================
 * 16. MOD STATE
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

  broadcastDevice(deviceId, state, found.deviceName);
  broadcastLog('info', `${found.deviceName}: ${modId} → ${enabled ? 'ON' : 'OFF'}`);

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
 * 17. INJECT
 * ===================================================================== */
app.post('/api/inject', rlInject, requireBoundDevice, wrap(async (req, res) => {
  const { game, timestamp, nonce } = parse(z.object({
    game: S.game, timestamp: z.number().optional(), nonce: S.nonce,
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
  const payload = { sid: crypto.randomBytes(16).toString('hex'), game, mods: activeMods, config, deviceId, plan: found.plan, ts: Date.now() };
  payload.sig = crypto.createHmac('sha256', CONFIG.ADMIN_SECRET).update(JSON.stringify(payload)).digest('hex').substring(0, 16);
  const payloadBase64 = Buffer.from(JSON.stringify(payload)).toString('base64');

  state.lastUpdate = Date.now();
  DB.saveModStates();

  logger.info({ deviceId, deviceName: found.deviceName, game, mods: activeMods }, 'inject');
  broadcastLog('info', `🎯 Inject ${found.deviceName} → ${game} [${activeMods.join(',')}]`);

  return res.json({ ok: true, msg: `Inject OK (${activeMods.length} mods)`, payloadBase64, sid: payload.sid, mods: activeMods, config, deviceId, expiresIn: 300 });
}));

/* =====================================================================
 * 18. AIMLOCK / SPEED / ANTIBAN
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
 * 19. MATCH / LEADERBOARD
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
  broadcastLog('info', `Trận mới ${found.deviceName}: ${body.result} ${body.kills}/${body.deaths}`);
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
 * 20. REPLAY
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
 * 21. CONFIG SYNC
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
 * 22. HEALTH / METRICS / STATUS
 * ===================================================================== */
app.get('/health', (_req, res) => res.json({ ok: true, uptime: process.uptime(), version: '4.2.0' }));
app.get('/ready',  (_req, res) => res.json({ ok: true, dataDir: CONFIG.DATA_DIR, keys: DB.keys.keys.length }));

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
    online: true, version: '4.2.0-ASTRA',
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
 * 23. BACKGROUND JOBS
 * ===================================================================== */
setInterval(() => {
  const now = Date.now();
  const before = DB.keys.keys.length;
  DB.keys.keys = DB.keys.keys.filter(k => !k.expiresAt || new Date(k.expiresAt).getTime() > now);
  if (DB.keys.keys.length !== before) { DB._reindex(); DB.saveKeys(); logger.info({ removed: before - DB.keys.keys.length }, 'cleanup expired'); }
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
 * 24. GRACEFUL SHUTDOWN
 * ===================================================================== */
let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info({ signal }, 'shutting down...');
  STORE.flushSync('keys', DB.keys);
  STORE.flushSync('matches', DB.matches);
  STORE.flushSync('replays', DB.replays);
  STORE.flushSync('configs', DB.configs);
  STORE.flushSync('modStates', DB.modStates);
  auditStream.end();
  server.close(() => { logger.info('closed'); process.exit(0); });
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT',  () => shutdown('SIGINT'));
process.on('uncaughtException',  e => { logger.fatal({ err: e.message, stack: e.stack }, 'uncaught'); shutdown('uncaught'); });
process.on('unhandledRejection', e => { logger.fatal({ err: String(e) }, 'unhandledRejection'); });

/* =====================================================================
 * 25. START
 * ===================================================================== */
const server = app.listen(CONFIG.PORT, '0.0.0.0', () => {
  logger.info({
    port: CONFIG.PORT, env: CONFIG.NODE_ENV, version: '4.2.0',
    dataDir: CONFIG.DATA_DIR,
    keys: DB.keys.keys.length,
    matches: DB.matches.matches.length,
    replays: DB.replays.replays.length,
    modStates: Object.keys(DB.modStates.states).length,
  }, '🚀 ASTRA Server v4.2 started');
  logger.info(`🌐 Dashboard: http://localhost:${CONFIG.PORT}/admin`);
  if (CONFIG.ADMIN_SECRET.includes('CHANGE_ME')) logger.warn('⚠️  ĐỔI ADMIN_SECRET NGAY');
  if (CONFIG.JWT_SECRET.includes('CHANGE_ME'))   logger.warn('⚠️  ĐỔI JWT_SECRET NGAY');
});
