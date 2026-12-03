'use strict';
/* =====================================================================
 * License Server v4.1.1 — ASTRA Edition (FULL COMPAT - 1 FILE)
 * ===================================================================== */

const express    = require('express');
const crypto     = require('crypto');
const path       = require('path');
const fs         = require('fs');
const cors       = require('cors');
const helmet     = require('helmet');
const compression = require('compression');
const rateLimit  = require('express-rate-limit');
const jwt        = require('jsonwebtoken');
const Database   = require('better-sqlite3');
const { z }      = require('zod');

// --- CẤU HÌNH BIẾN MÔI TRƯỜNG ---
process.env.ADMIN_SECRET = process.env.ADMIN_SECRET || 'MySuperSecretAdminKey2024';
process.env.TOKEN_SECRET = process.env.TOKEN_SECRET || 'MySuperSecretTokenKey2024ForJWTSigning';
process.env.SEED_DEMO_KEYS = process.env.SEED_DEMO_KEYS || '1';
process.env.NODE_ENV = process.env.NODE_ENV || 'development';
// ---------------------------------

const VERSION = '4.1.1';
const PORT    = Number(process.env.PORT) || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET;
const TOKEN_SECRET = process.env.TOKEN_SECRET;
const ACCESS_TTL   = process.env.ACCESS_TTL  || '12h';
const REFRESH_TTL  = process.env.REFRESH_TTL || '30d';
const DB_PATH      = process.env.DB_PATH || path.join(__dirname, 'data.db');
const LOG_DIR      = process.env.LOG_DIR || path.dirname(DB_PATH);
const AUDIT_FILE   = path.join(LOG_DIR, 'audit.log');
const NODE_ENV     = process.env.NODE_ENV;

if (ADMIN_SECRET.length < 16) { console.error('FATAL: ADMIN_SECRET phải >= 16 ký tự'); process.exit(1); }
if (TOKEN_SECRET.length < 32) { console.error('FATAL: TOKEN_SECRET phải >= 32 ký tự'); process.exit(1); }
if (!fs.existsSync(LOG_DIR)) fs.mkdirSync(LOG_DIR, { recursive: true });

/* =====================================================================
 * 1. DATABASE
 * ===================================================================== */
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');

db.exec(`
CREATE TABLE IF NOT EXISTS keys (
  key           TEXT PRIMARY KEY,
  plan          TEXT NOT NULL,
  duration_days INTEGER NOT NULL,
  used          INTEGER NOT NULL DEFAULT 0,
  expires_at    TEXT,
  iccid         TEXT,
  meid          TEXT,
  device_name   TEXT,
  hwid          TEXT,
  registered_at TEXT,
  change_count  INTEGER NOT NULL DEFAULT 0,
  max_changes   INTEGER NOT NULL DEFAULT 3,
  hard_lock     INTEGER NOT NULL DEFAULT 0,
  created_at    TEXT,
  renew_count   INTEGER NOT NULL DEFAULT 0,
  last_renew_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_keys_device
  ON keys(iccid, meid) WHERE iccid IS NOT NULL AND meid IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_keys_expires ON keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_keys_created ON keys(created_at);

CREATE TABLE IF NOT EXISTS key_history (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  key    TEXT NOT NULL,
  action TEXT NOT NULL,
  data   TEXT,
  at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_key ON key_history(key, id DESC);

CREATE TABLE IF NOT EXISTS matches (
  id          TEXT PRIMARY KEY,
  device_id   TEXT NOT NULL,
  device_name TEXT,
  plan        TEXT,
  category    TEXT NOT NULL,
  result      TEXT NOT NULL,
  kills       INTEGER NOT NULL DEFAULT 0,
  deaths      INTEGER NOT NULL DEFAULT 0,
  assists     INTEGER NOT NULL DEFAULT 0,
  duration    INTEGER NOT NULL DEFAULT 0,
  session_id  TEXT,
  timestamp   INTEGER NOT NULL,
  idempotency_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_matches_device ON matches(device_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_matches_time   ON matches(timestamp);
CREATE INDEX IF NOT EXISTS idx_matches_cat    ON matches(category, timestamp DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_matches_idem
  ON matches(device_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS replays (
  id        TEXT PRIMARY KEY,
  match_id  TEXT NOT NULL,
  device_id TEXT NOT NULL,
  events    TEXT NOT NULL,
  timestamp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replays_device ON replays(device_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS configs (
  device_id  TEXT PRIMARY KEY,
  config     TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS features (
  device_id  TEXT NOT NULL,
  feature_id TEXT NOT NULL,
  enabled    INTEGER NOT NULL DEFAULT 0,
  config     TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (device_id, feature_id)
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY,
  exp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_exp ON revoked_tokens(exp);
`);

const TABLE_COLUMNS = {
  keys:         ['key','plan','duration_days','used','expires_at','iccid','meid','device_name','hwid','registered_at','change_count','max_changes','hard_lock','created_at','renew_count','last_renew_at'],
  key_history:  ['id','key','action','data','at'],
  matches:      ['id','device_id','device_name','plan','category','result','kills','deaths','assists','duration','session_id','timestamp','idempotency_key'],
  replays:      ['id','match_id','device_id','events','timestamp'],
  configs:      ['device_id','config','updated_at'],
  features:     ['device_id','feature_id','enabled','config','updated_at']
};

/* Seed demo */
if (process.env.SEED_DEMO_KEYS === '1' && db.prepare('SELECT COUNT(*) c FROM keys').get().c === 0) {
  const ins = db.prepare(`INSERT INTO keys (key, plan, duration_days, max_changes, hard_lock, created_at)
                          VALUES (@key, @plan, @days, @max, @hard, @now)`);
  const now = new Date().toISOString();
  [
    { key: 'DEMO-VIP-0001',  plan: 'VIP',  days: 30, max: 3, hard: 0 },
    { key: 'DEMO-PRO-0001',  plan: 'PRO',  days: 14, max: 3, hard: 0 },
    { key: 'DEMO-FREE-0001', plan: 'FREE', days: 3,  max: 1, hard: 1 },
    { key: 'ASTRA-VIP-8888', plan: 'VIP',  days: 30, max: 3, hard: 0 }
  ].forEach(k => ins.run({ ...k, now }));
  console.log('✅ Đã tạo sẵn các Key Demo (DEMO-VIP-0001, ASTRA-VIP-8888, ...)');
}

const q = {
  getKey:         db.prepare('SELECT * FROM keys WHERE key = ?'),
  findByDevice:   db.prepare('SELECT * FROM keys WHERE iccid = ? AND meid = ? AND key != ?'),
  activate:       db.prepare('UPDATE keys SET used = 1, expires_at = ? WHERE key = ? AND used = 0'),
  bind:           db.prepare(`UPDATE keys SET iccid = @iccid, meid = @meid, device_name = @deviceName, hwid = @hwid, registered_at = @at WHERE key = @key`),
  rename:         db.prepare('UPDATE keys SET device_name = ? WHERE key = ?'),
  change:         db.prepare(`UPDATE keys SET iccid = @iccid, meid = @meid, device_name = @deviceName, change_count = change_count + 1 WHERE key = @key`),
  unbind:         db.prepare(`UPDATE keys SET iccid = NULL, meid = NULL, device_name = NULL, registered_at = NULL, change_count = 0 WHERE key = ?`),
  setHardLock:    db.prepare('UPDATE keys SET hard_lock = ? WHERE key = ?'),
  resetChanges:   db.prepare('UPDATE keys SET change_count = 0 WHERE key = ?'),
  renew:          db.prepare(`UPDATE keys SET duration_days = duration_days + @add, expires_at = @newExp,
                              renew_count = renew_count + 1, last_renew_at = @now WHERE key = @key`),
  addHistory:     db.prepare('INSERT INTO key_history (key, action, data, at) VALUES (?, ?, ?, ?)'),
  insertKey:      db.prepare(`INSERT OR IGNORE INTO keys (key, plan, duration_days, max_changes, hard_lock, created_at)
                              VALUES (@key, @plan, @durationDays, @maxChanges, @hardLock, @createdAt)`),
  deleteKey:      db.prepare('DELETE FROM keys WHERE key = ?'),
  revokeToken:    db.prepare('INSERT OR IGNORE INTO revoked_tokens (jti, exp) VALUES (?, ?)'),
  isRevoked:      db.prepare('SELECT 1 FROM revoked_tokens WHERE jti = ?'),
  purgeRevoked:   db.prepare('DELETE FROM revoked_tokens WHERE exp < ?')
};

function addHistory(key, action, data) {
  q.addHistory.run(key, action, data ? JSON.stringify(data) : null, new Date().toISOString());
}

/* =====================================================================
 * 2. LOGGER + AUDIT
 * ===================================================================== */
const AUDIT_MAX_SIZE = 10 * 1024 * 1024;
const AUDIT_MAX_FILES = 5;

function rotateAudit() {
  try {
    if (!fs.existsSync(AUDIT_FILE)) return;
    if (fs.statSync(AUDIT_FILE).size < AUDIT_MAX_SIZE) return;
    for (let i = AUDIT_MAX_FILES - 1; i >= 1; i--) {
      const from = `${AUDIT_FILE}.${i}`;
      const to   = `${AUDIT_FILE}.${i + 1}`;
      if (fs.existsSync(from)) fs.renameSync(from, to);
    }
    fs.renameSync(AUDIT_FILE, `${AUDIT_FILE}.1`);
  } catch (e) { console.error('[AUDIT] rotate error:', e.message); }
}

function auditLog(action, data) {
  try {
    rotateAudit();
    fs.appendFileSync(AUDIT_FILE, JSON.stringify({ t: new Date().toISOString(), action, ...data }) + '\n');
  } catch (e) { console.error('[AUDIT] write error:', e.message); }
}

/* =====================================================================
 * 3. TIỆN ÍCH
 * ===================================================================== */
const PLAN_RANK = { FREE: 0, PRO: 1, VIP: 2 };
const FEATURES = {
  basic:     { plan: 'FREE', description: 'Tính năng cơ bản' },
  analytics: { plan: 'PRO',  description: 'Thống kê nâng cao' },
  export:    { plan: 'PRO',  description: 'Xuất dữ liệu' },
  priority:  { plan: 'VIP',  description: 'Hỗ trợ ưu tiên' },
  advanced:  { plan: 'VIP',  description: 'Công cụ nâng cao' },
  // App MOD IDs
  speed:       { plan: 'FREE', description: 'Speedhack' },
  wallhack:    { plan: 'PRO',  description: 'Wallhack' },
  antiban:     { plan: 'PRO',  description: 'Anti-Ban' },
  norecoil:    { plan: 'PRO',  description: 'No Recoil' },
  aimbot:      { plan: 'VIP',  description: 'Aimbot' },
  fly:         { plan: 'VIP',  description: 'Fly Hack' },
  magicbullet: { plan: 'VIP',  description: 'Magic Bullet' }
};

function makeDeviceId(iccid, meid) {
  if (!iccid || !meid) return null;
  return crypto.createHash('sha256').update(iccid + '|' + meid).digest('hex').substring(0, 20).toUpperCase();
}

function getHWID(req) {
  const stable = req.headers['x-device-id']
    || [req.headers['user-agent'] || '', req.headers['accept-language'] || '', req.headers['sec-ch-ua'] || ''].join('|');
  return crypto.createHash('sha256').update(stable).digest('hex').substring(0, 32);
}

const isExpired = row => !!row.expires_at && Date.now() > new Date(row.expires_at).getTime();

function lookupKey(key) {
  const row = q.getKey.get(key);
  if (!row) return { status: 404, msg: 'Key không tồn tại' };
  if (isExpired(row)) return { status: 403, msg: 'Key đã hết hạn' };
  return { row };
}

const maskId = s => s && s.length > 8 ? s.slice(0, 4) + '****' + s.slice(-4) : '****';
const remainChanges = row => row.hard_lock ? 0 : Math.max(0, row.max_changes - row.change_count);

function issueTokens(row) {
  const deviceId = makeDeviceId(row.iccid, row.meid) || 'UNBOUND_DEVICE';
  const jti = crypto.randomBytes(16).toString('hex');
  const accessToken = jwt.sign(
    { k: row.key, d: deviceId, jti, typ: 'access' },
    TOKEN_SECRET, { expiresIn: ACCESS_TTL, algorithm: 'HS256' }
  );
  const refreshToken = jwt.sign(
    { k: row.key, d: deviceId, jti: crypto.randomBytes(16).toString('hex'), typ: 'refresh' },
    TOKEN_SECRET, { expiresIn: REFRESH_TTL, algorithm: 'HS256' }
  );
  return { accessToken, refreshToken, deviceId };
}

function generateKeyString(prefix, plan, length = 12) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = '';
  for (let i = 0; i < length; i++) s += chars[crypto.randomInt(0, chars.length)];
  return `${prefix}-${plan}-${s}`;
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const metrics = {
  requests: 0, errors: 0, startAt: Date.now(),
  counters: {}
};
function bump(name) { metrics.counters[name] = (metrics.counters[name] || 0) + 1; }

/* =====================================================================
 * 4. SCHEMA VALIDATE
 * ===================================================================== */
const keySchema = z.string().trim().min(1).max(64).transform(s => s.toUpperCase());
const iccidSchema = z.string()
  .transform(s => s.replace(/[\s-]/g, ''))
  .refine(s => /^\d{18,22}$/.test(s), 'ICCID không hợp lệ (18-22 số)');
const meidSchema = z.string()
  .transform(s => s.replace(/[\s:-]/g, '').toUpperCase())
  .refine(s => /^[0-9A-F]{14}$/.test(s) || /^\d{18}$/.test(s), 'MEID không hợp lệ');
const nameSchema = z.string().trim().max(50);
const planSchema = z.enum(['FREE', 'PRO', 'VIP']);
const limitSchema = (def, max) => z.coerce.number().int().min(1).max(max).default(def);

const replayEventSchema = z.object({
  t: z.number().int().nonnegative(),
  type: z.string().max(32),
  data: z.record(z.any()).optional()
}).passthrough();

const S = {
  key: z.object({ key: keySchema }),
  register: z.object({ key: keySchema, iccid: iccidSchema.optional(), meid: meidSchema.optional(), deviceName: nameSchema.optional(), hwid: z.string().max(128).optional() }),
  session: z.object({ key: keySchema, iccid: iccidSchema.optional(), meid: meidSchema.optional() }),
  refresh: z.object({ refreshToken: z.string().min(20) }),
  revoke:  z.object({ token: z.string().min(20) }),
  change:  z.object({ key: keySchema, iccid: iccidSchema, meid: meidSchema, deviceName: nameSchema.optional(), reason: z.string().max(200).optional() }),
  unbind:  z.object({ key: keySchema, resetHardLock: z.boolean().optional() }),
  setHardLock: z.object({ key: keySchema, hardLock: z.boolean() }),
  renew:   z.object({ key: keySchema, addDays: z.coerce.number().int().min(1).max(3650) }),
  listKeys: z.object({ filter: z.enum(['active','expired','unbound','bound','hardlock']).optional(), limit: limitSchema(200, 1000), offset: z.coerce.number().int().min(0).default(0) }),
  genKeys: z.object({
    count: z.coerce.number().int().min(1).max(500).default(1),
    plan: planSchema.default('VIP'),
    durationDays: z.coerce.number().int().min(1).max(3650).default(30),
    hardLock: z.boolean().default(true),
    maxChanges: z.coerce.number().int().min(0).max(20).default(3),
    prefix: z.string().regex(/^[A-Z0-9]{2,10}$/).default('LIC')
  }),
  deleteKeys: z.object({ keys: z.array(keySchema).min(1).max(1000) }),
  restore: z.object({ backup: z.object({ tables: z.record(z.array(z.record(z.any()))) }) }),
  toggle: z.object({ featureId: z.string().max(32), enabled: z.boolean(), config: z.record(z.any()).optional() }),
  featureConfig: z.object({ featureId: z.string().max(32), config: z.record(z.any()) }),
  adminFeature: z.object({
    deviceId: z.string().min(10).max(32),
    featureId: z.string().max(32),
    enabled: z.boolean(),
    config: z.record(z.any()).optional()
  }),
  matchSave: z.object({
    category: z.string().trim().min(1).max(50),
    result: z.enum(['win','lose','draw']),
    kills: z.coerce.number().int().min(0).max(10000).default(0),
    deaths: z.coerce.number().int().min(0).max(10000).default(0),
    assists: z.coerce.number().int().min(0).max(10000).default(0),
    duration: z.coerce.number().int().min(0).max(86400).default(0),
    sessionId: z.string().max(64).optional(),
    idempotencyKey: z.string().max(64).optional()
  }),
  history: z.object({ limit: limitSchema(50, 200) }),
  leaderboard: z.object({
    category: z.string().max(50).optional(),
    metric: z.enum(['kills','deaths','wins','matches']).default('kills'),
    period: z.enum(['day','week','month','all']).default('all'),
    limit: limitSchema(20, 100)
  }),
  replaySave: z.object({ matchId: z.string().min(1).max(64), events: z.array(replayEventSchema).max(1000) }),
  replayGet: z.object({ replayId: z.string().max(64).optional(), matchId: z.string().max(64).optional() })
    .refine(v => v.replayId || v.matchId, 'Cần replayId hoặc matchId'),
  configSave: z.object({ config: z.record(z.any()) })
};

function validate(schema) {
  return (req, res, next) => {
    const r = schema.safeParse(req.body ?? {});
    if (!r.success) {
      const issue = r.error.issues[0];
      return res.status(400).json({ ok: false, msg: `${issue.path.join('.') || 'body'}: ${issue.message}` });
    }
    req.body = r.data;
    next();
  };
}

/* =====================================================================
 * 5. APP + MIDDLEWARE
 * ===================================================================== */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', Number(process.env.TRUST_PROXY) || 0);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(compression());

app.use(cors({
  origin: '*',
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Admin-Secret', 'X-Device-Id', 'Idempotency-Key'],
  maxAge: 600
}));

app.use(express.json({ limit: '2mb' }));

app.use((req, res, next) => {
  console.log(`[KẾT NỐI] ${new Date().toLocaleTimeString()} - ${req.method} ${req.url} (IP: ${req.ip})`);
  metrics.requests++;
  res.on('finish', () => { if (res.statusCode >= 500) metrics.errors++; });
  next();
});

const limiter = (windowMs, max, msg) => rateLimit({
  windowMs, max, standardHeaders: true, legacyHeaders: false, message: { ok: false, msg }
});
app.use(limiter(60 * 1000, 300, 'Quá nhiều request'));
const keyLimiter   = limiter(60 * 1000, 100, 'Quá nhiều lần thử');
const adminLimiter = limiter(60 * 1000, 60, 'Quá nhiều request admin');

function requireAdmin(req, res, next) {
  const h = req.headers['authorization'] || '';
  const provided = h.startsWith('Bearer ') ? h.slice(7) : req.headers['x-admin-secret'];
  if (!provided || !safeEqual(provided, ADMIN_SECRET)) {
    auditLog('ADMIN_DENIED', { ip: req.ip, path: req.path });
    return res.status(403).json({ ok: false, msg: 'Không có quyền' });
  }
  next();
}

function requireAuth(req, res, next) {
  const h = req.headers['authorization'] || '';
  if (!h.startsWith('Bearer ')) return res.status(401).json({ ok: false, msg: 'Thiếu token' });
  let payload;
  try { payload = jwt.verify(h.slice(7), TOKEN_SECRET, { algorithms: ['HS256'] }); }
  catch (e) {
    return res.status(401).json({ ok: false, msg: e.name === 'TokenExpiredError' ? 'Token đã hết hạn' : 'Token không hợp lệ' });
  }
  if (payload.typ !== 'access') return res.status(401).json({ ok: false, msg: 'Sai loại token' });
  if (payload.jti && q.isRevoked.get(payload.jti)) return res.status(401).json({ ok: false, msg: 'Token đã bị thu hồi' });

  const { row, status, msg } = lookupKey(payload.k);
  if (!row) return res.status(status).json({ ok: false, msg });

  if (row.iccid && row.meid) {
    const deviceId = makeDeviceId(row.iccid, row.meid);
    if (payload.d !== 'UNBOUND_DEVICE' && deviceId !== payload.d) return res.status(401).json({ ok: false, msg: 'Thiết bị đã thay đổi' });
    req.deviceId = deviceId;
  } else {
    req.deviceId = payload.d || 'UNBOUND_DEVICE';
  }

  req.license = row;
  req.tokenPayload = payload;
  next();
}

/* =====================================================================
 * 6. AUTH / KEY CHECK
 * ===================================================================== */
function handleKeyAuth(req, res) {
  const key = req.body.key || req.body.licenseKey || req.body.license_key || req.body.accessKey || req.body.keyCode;
  if (!key) return res.status(400).json({ ok: false, msg: 'Vui lòng gửi Key lên server' });

  let { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });

  if (!row.used) {
    const expiresAt = new Date(Date.now() + row.duration_days * 86400000).toISOString();
    q.activate.run(expiresAt, row.key);
    addHistory(row.key, 'ACTIVATE', { expiresAt });
    row = q.getKey.get(row.key);
    bump('key_activated');
  }

  const { accessToken, refreshToken, deviceId } = issueTokens(row);

  res.json({
    ok: true, success: true, status: 'success', msg: 'OK',
    plan: row.plan, expire: new Date(row.expires_at).getTime(), expiresAt: new Date(row.expires_at).getTime(),
    isDeviceRegistered: !!(row.iccid && row.meid),
    deviceId: deviceId,
    deviceName: row.device_name || 'Thiết bị',
    hardLock: !!row.hard_lock,
    changeCount: row.change_count, maxChanges: row.max_changes, remainChanges: remainChanges(row),
    accessToken, refreshToken, token: accessToken, jwt: accessToken
  });
}

app.post('/api/check-key', keyLimiter, handleKeyAuth);
app.post('/api/login', keyLimiter, handleKeyAuth);
app.post('/api/auth', keyLimiter, handleKeyAuth);
app.post('/api/verify', keyLimiter, handleKeyAuth);
app.post('/api/check', keyLimiter, handleKeyAuth);

app.post('/api/register-device', keyLimiter, validate(S.register), (req, res) => {
  const { key, iccid, meid, deviceName, hwid } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });

  if (!iccid || !meid) {
    const { accessToken, refreshToken, deviceId } = issueTokens(row);
    return res.json({ ok: true, msg: 'Đăng ký thành công', accessToken, refreshToken, token: accessToken, deviceId });
  }

  const deviceId = makeDeviceId(iccid, meid);
  if (row.iccid && row.meid) {
    if (row.iccid === iccid && row.meid === meid) {
      if (deviceName) q.rename.run(deviceName, row.key);
      const fresh = q.getKey.get(row.key);
      const { accessToken, refreshToken } = issueTokens(fresh);
      return res.json({ ok: true, msg: 'Đã liên kết đúng', accessToken, refreshToken, token: accessToken, deviceId, deviceName: fresh.device_name });
    }
    if (row.hard_lock) return res.status(423).json({ ok: false, msg: 'Key đã khóa cứng', hardLock: true });
    return res.status(403).json({ ok: false, msg: 'Key đã liên kết thiết bị khác' });
  }

  const at = new Date().toISOString();
  db.transaction(() => {
    q.bind.run({ key: row.key, iccid, meid, deviceName: deviceName || 'Device', hwid: hwid || getHWID(req), at });
    addHistory(row.key, 'REGISTER', { deviceId, hardLock: !!row.hard_lock });
  })();
  const fresh = q.getKey.get(row.key);
  const { accessToken, refreshToken } = issueTokens(fresh);
  res.json({ ok: true, msg: 'Đăng ký OK', accessToken, refreshToken, token: accessToken, deviceId, deviceName: fresh.device_name, registeredAt: at, hardLock: !!fresh.hard_lock, changeCount: 0, maxChanges: fresh.max_changes });
});

app.post('/api/session', keyLimiter, validate(S.session), (req, res) => {
  const { key, iccid, meid } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });

  if (iccid && meid && row.iccid && row.meid) {
    if (row.iccid !== iccid || row.meid !== meid) return res.status(403).json({ ok: false, msg: 'Sai thiết bị' });
  }

  const { accessToken, refreshToken, deviceId } = issueTokens(row);
  res.json({
    ok: true, accessToken, refreshToken, token: accessToken, deviceId,
    plan: row.plan, expire: new Date(row.expires_at).getTime(),
    hardLock: !!row.hard_lock, deviceName: row.device_name,
    changeCount: row.change_count, maxChanges: row.max_changes, remainChanges: remainChanges(row)
  });
});

app.post('/api/refresh', keyLimiter, validate(S.refresh), (req, res) => {
  let payload;
  try { payload = jwt.verify(req.body.refreshToken, TOKEN_SECRET, { algorithms: ['HS256'] }); }
  catch { return res.status(401).json({ ok: false, msg: 'Refresh token không hợp lệ' }); }
  if (payload.typ !== 'refresh') return res.status(401).json({ ok: false, msg: 'Sai loại token' });

  const { row, status, msg } = lookupKey(payload.k);
  if (!row) return res.status(status).json({ ok: false, msg });

  const { accessToken, refreshToken } = issueTokens(row);
  res.json({ ok: true, accessToken, refreshToken, token: accessToken, expire: new Date(row.expires_at).getTime() });
});

app.post('/api/revoke', requireAuth, validate(S.revoke), (req, res) => {
  try {
    const p = jwt.verify(req.body.token, TOKEN_SECRET, { algorithms: ['HS256'] });
    if (p.k !== req.license.key) return res.status(403).json({ ok: false, msg: 'Không phải token của bạn' });
    if (p.jti && p.exp) q.revokeToken.run(p.jti, p.exp);
    auditLog('REVOKE', { ip: req.ip, key: req.license.key, jti: p.jti });
    res.json({ ok: true, msg: 'Đã thu hồi token' });
  } catch { return res.status(400).json({ ok: false, msg: 'Token không hợp lệ' }); }
});

app.get('/api/device-info', requireAuth, (req, res) => {
  const r = req.license;
  res.json({
    ok: true, bound: true, deviceId: req.deviceId, deviceName: r.device_name,
    iccidMasked: maskId(r.iccid), meidMasked: maskId(r.meid),
    registeredAt: r.registered_at, plan: r.plan, hardLock: !!r.hard_lock,
    changeCount: r.change_count, maxChanges: r.max_changes, remainChanges: remainChanges(r),
    renewCount: r.renew_count, lastRenewAt: r.last_renew_at
  });
});

app.post('/api/change-device', keyLimiter, validate(S.change), (req, res) => {
  const { key, iccid, meid, deviceName, reason } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!row.iccid) return res.status(400).json({ ok: false, msg: 'Chưa đăng ký thiết bị' });
  if (row.hard_lock) return res.status(423).json({ ok: false, msg: 'Key đã khóa cứng. Liên hệ admin.', hardLock: true });
  if (row.iccid === iccid && row.meid === meid) return res.json({ ok: true, msg: 'Trùng thiết bị hiện tại', deviceId: makeDeviceId(iccid, meid) });
  if (row.change_count >= row.max_changes) return res.status(429).json({ ok: false, msg: `Đã đổi tối đa (${row.max_changes} lần)`, changeCount: row.change_count, maxChanges: row.max_changes });
  if (q.findByDevice.get(iccid, meid, row.key)) return res.status(409).json({ ok: false, msg: 'Thiết bị đã liên kết với key khác' });

  const oldDeviceId = makeDeviceId(row.iccid, row.meid);
  db.transaction(() => {
    addHistory(row.key, 'CHANGE', { from: oldDeviceId, to: makeDeviceId(iccid, meid), reason: reason || '' });
    q.change.run({ key: row.key, iccid, meid, deviceName: deviceName || row.device_name || 'Device' });
  })();
  const fresh = q.getKey.get(row.key);
  const { accessToken, refreshToken } = issueTokens(fresh);
  bump('device_changed');
  res.json({ ok: true, msg: 'Đổi thiết bị OK', accessToken, refreshToken, token: accessToken, oldDeviceId, newDeviceId: makeDeviceId(iccid, meid), changeCount: fresh.change_count, maxChanges: fresh.max_changes, remainChanges: remainChanges(fresh) });
});

/* =====================================================================
 * 7. FEATURE FLAGS (auth-based, route gốc)
 * ===================================================================== */
const getFeatureRows     = db.prepare('SELECT feature_id, enabled, config FROM features WHERE device_id = ?');
const upsertFeature      = db.prepare(`INSERT INTO features (device_id, feature_id, enabled, config, updated_at)
  VALUES (@deviceId, @featureId, @enabled, @config, @now)
  ON CONFLICT(device_id, feature_id) DO UPDATE SET enabled = excluded.enabled,
    config = COALESCE(excluded.config, features.config), updated_at = excluded.updated_at`);
const upsertFeatureConfig = db.prepare(`INSERT INTO features (device_id, feature_id, enabled, config, updated_at)
  VALUES (@deviceId, @featureId, 0, @config, @now)
  ON CONFLICT(device_id, feature_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`);

const canUse = (plan, featureId) => (PLAN_RANK[plan] ?? 0) >= (PLAN_RANK[FEATURES[featureId]?.plan] ?? 0);

app.get('/api/features', requireAuth, (req, res) => {
  const saved = Object.fromEntries(getFeatureRows.all(req.deviceId).map(r => [r.feature_id, r]));
  const features = Object.entries(FEATURES).map(([id, f]) => ({
    id, description: f.description, requiredPlan: f.plan,
    available: canUse(req.license.plan, id),
    enabled: !!saved[id]?.enabled && canUse(req.license.plan, id),
    config: saved[id]?.config ? JSON.parse(saved[id].config) : null
  }));
  res.json({ ok: true, plan: req.license.plan, features });
});

app.post('/api/features/toggle', requireAuth, validate(S.toggle), (req, res) => {
  const { featureId, enabled, config } = req.body;
  if (!FEATURES[featureId]) return res.status(400).json({ ok: false, msg: 'Tính năng không tồn tại' });
  if (!canUse(req.license.plan, featureId)) return res.status(403).json({ ok: false, msg: `Gói ${req.license.plan} cần nâng lên ${FEATURES[featureId].plan}` });
  upsertFeature.run({ deviceId: req.deviceId, featureId, enabled: enabled ? 1 : 0, config: config ? JSON.stringify(config) : null, now: Date.now() });
  res.json({ ok: true, featureId, enabled });
});

app.post('/api/features/config', requireAuth, validate(S.featureConfig), (req, res) => {
  const { featureId, config } = req.body;
  if (!FEATURES[featureId]) return res.status(400).json({ ok: false, msg: 'Tính năng không tồn tại' });
  if (!canUse(req.license.plan, featureId)) return res.status(403).json({ ok: false, msg: `Gói ${req.license.plan} cần nâng lên ${FEATURES[featureId].plan}` });
  upsertFeatureConfig.run({ deviceId: req.deviceId, featureId, config: JSON.stringify(config), now: Date.now() });
  res.json({ ok: true, msg: 'Đã cập nhật config', config });
});

/* =====================================================================
 * 8. MATCH & LEADERBOARD
 * ===================================================================== */
const insertMatch = db.prepare(`INSERT INTO matches (id, device_id, device_name, plan, category, result, kills, deaths, assists, duration, session_id, timestamp, idempotency_key)
  VALUES (@id, @deviceId, @deviceName, @plan, @category, @result, @kills, @deaths, @assists, @duration, @sessionId, @timestamp, @idem)`);
const trimMatches = db.prepare(`DELETE FROM matches WHERE device_id = ? AND id NOT IN
  (SELECT id FROM matches WHERE device_id = ? ORDER BY timestamp DESC LIMIT 1000)`);

app.post('/api/match/save', requireAuth, validate(S.matchSave), (req, res) => {
  const b = req.body;
  const idem = b.idempotencyKey || req.headers['idempotency-key'] || null;

  if (idem) {
    const existing = db.prepare('SELECT id FROM matches WHERE device_id = ? AND idempotency_key = ?').get(req.deviceId, idem);
    if (existing) return res.json({ ok: true, msg: 'Đã lưu trước đó (idempotent)', matchId: existing.id, idempotent: true });
  }

  const match = {
    id: 'M-' + crypto.randomBytes(8).toString('hex'),
    deviceId: req.deviceId, deviceName: req.license.device_name, plan: req.license.plan,
    category: b.category, result: b.result, kills: b.kills, deaths: b.deaths, assists: b.assists,
    duration: b.duration, sessionId: b.sessionId || null, timestamp: Date.now(), idem
  };
  db.transaction(() => { insertMatch.run(match); trimMatches.run(req.deviceId, req.deviceId); })();
  bump('match_saved');
  res.json({ ok: true, msg: 'Đã lưu match', matchId: match.id });
});

app.post('/api/match/history', requireAuth, validate(S.history), (req, res) => {
  const rows = db.prepare('SELECT * FROM matches WHERE device_id = ? ORDER BY timestamp DESC LIMIT ?').all(req.deviceId, req.body.limit);
  res.json({ ok: true, total: rows.length, matches: rows });
});

app.post('/api/leaderboard', validate(S.leaderboard), (req, res) => {
  const { category, metric, period, limit } = req.body;
  const periods = { day: 86400000, week: 7 * 86400000, month: 30 * 86400000 };
  const cutoff = period === 'all' ? 0 : Date.now() - periods[period];
  const params = [cutoff];
  let where = 'timestamp >= ?';
  if (category) { where += ' AND category = ?'; params.push(category); }
  params.push(limit);
  const rows = db.prepare(`SELECT device_id, MAX(device_name) AS device_name, MAX(plan) AS plan,
      SUM(kills) AS kills, SUM(deaths) AS deaths, SUM(result = 'win') AS wins, COUNT(*) AS matches
    FROM matches WHERE ${where} GROUP BY device_id ORDER BY ${metric} DESC LIMIT ?`).all(...params);
  res.json({
    ok: true, metric, period, total: rows.length,
    leaderboard: rows.map((d, i) => ({
      rank: i + 1, player: d.device_name || 'Player', plan: d.plan, tag: d.device_id.slice(0, 6),
      kills: d.kills, deaths: d.deaths, wins: d.wins, matches: d.matches,
      kd: d.deaths > 0 ? +(d.kills / d.deaths).toFixed(2) : d.kills
    }))
  });
});

/* =====================================================================
 * 9. REPLAY
 * ===================================================================== */
app.post('/api/replay/save', requireAuth, validate(S.replaySave), (req, res) => {
  const { matchId, events } = req.body;
  const owns = db.prepare('SELECT 1 FROM matches WHERE id = ? AND device_id = ?').get(matchId, req.deviceId);
  if (!owns) return res.status(404).json({ ok: false, msg: 'Match không tồn tại' });
  const id = 'R-' + crypto.randomBytes(8).toString('hex');
  db.transaction(() => {
    db.prepare('INSERT INTO replays (id, match_id, device_id, events, timestamp) VALUES (?, ?, ?, ?, ?)')
      .run(id, matchId, req.deviceId, JSON.stringify(events), Date.now());
    db.prepare(`DELETE FROM replays WHERE device_id = ? AND id NOT IN
      (SELECT id FROM replays WHERE device_id = ? ORDER BY timestamp DESC LIMIT 100)`).run(req.deviceId, req.deviceId);
  })();
  bump('replay_saved');
  res.json({ ok: true, msg: 'Đã lưu replay', replayId: id });
});

app.post('/api/replay/get', requireAuth, validate(S.replayGet), (req, res) => {
  const { replayId, matchId } = req.body;
  const row = replayId
    ? db.prepare('SELECT * FROM replays WHERE id = ? AND device_id = ?').get(replayId, req.deviceId)
    : db.prepare('SELECT * FROM replays WHERE match_id = ? AND device_id = ?').get(matchId, req.deviceId);
  if (!row) return res.status(404).json({ ok: false, msg: 'Không tìm thấy' });
  res.json({ ok: true, replay: { id: row.id, matchId: row.match_id, events: JSON.parse(row.events), timestamp: row.timestamp } });
});

app.post('/api/replay/list', requireAuth, validate(S.history), (req, res) => {
  const rows = db.prepare('SELECT id, match_id, timestamp, events FROM replays WHERE device_id = ? ORDER BY timestamp DESC LIMIT ?').all(req.deviceId, req.body.limit);
  res.json({ ok: true, total: rows.length, replays: rows.map(r => ({ id: r.id, matchId: r.match_id, timestamp: r.timestamp, eventCount: JSON.parse(r.events).length })) });
});

/* =====================================================================
 * 10. CONFIG SYNC (auth-based)
 * ===================================================================== */
app.post('/api/config/save-auth', requireAuth, validate(S.configSave), (req, res) => {
  db.prepare(`INSERT INTO configs (device_id, config, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(device_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`)
    .run(req.deviceId, JSON.stringify(req.body.config), Date.now());
  res.json({ ok: true, msg: 'Đã lưu config' });
});

app.get('/api/config/load', requireAuth, (req, res) => {
  const row = db.prepare('SELECT config, updated_at FROM configs WHERE device_id = ?').get(req.deviceId);
  if (!row) return res.json({ ok: true, config: null, msg: 'Chưa có config' });
  res.json({ ok: true, config: JSON.parse(row.config), updatedAt: row.updated_at });
});

/* =====================================================================
 * 11. COMPAT ROUTES CHO APP ASTRA CLIENT
 * App gửi key trong body (không Bearer)
 * ===================================================================== */
const compatKeySchema = z.object({
  key: keySchema,
  modId: z.string().max(32).optional(),
  enabled: z.boolean().optional(),
  config: z.record(z.any()).optional(),
  game: z.string().max(100).optional(),
  timestamp: z.number().optional(),
  hwid: z.string().max(128).optional(),
  iccid: iccidSchema.optional(),
  meid: meidSchema.optional(),
  deviceName: nameSchema.optional()
}).passthrough();

function resolveDeviceId(row) {
  return makeDeviceId(row.iccid, row.meid) || ('UNBOUND_' + row.key);
}

// MOD TOGGLE
app.post('/api/mod/toggle', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { key, modId, enabled, config } = p.data;
  if (!modId) return res.status(400).json({ ok: false, msg: 'Thiếu modId' });
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!FEATURES[modId]) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại: ' + modId });
  if (!canUse(row.plan, modId)) return res.status(403).json({ ok: false, msg: `Gói ${row.plan} cần nâng lên ${FEATURES[modId].plan}` });
  const deviceId = resolveDeviceId(row);
  upsertFeature.run({
    deviceId, featureId: modId,
    enabled: enabled ? 1 : 0,
    config: config ? JSON.stringify(config) : null,
    now: Date.now()
  });
  auditLog('MOD_TOGGLE', { ip: req.ip, key: row.key, modId, enabled: !!enabled });
  res.json({ ok: true, modId, enabled: !!enabled });
});

// MOD CONFIG
app.post('/api/mod/config', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { key, modId, config } = p.data;
  if (!modId || !config) return res.status(400).json({ ok: false, msg: 'Thiếu modId/config' });
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!FEATURES[modId]) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại' });
  const deviceId = resolveDeviceId(row);
  upsertFeatureConfig.run({
    deviceId, featureId: modId,
    config: JSON.stringify(config), now: Date.now()
  });
  res.json({ ok: true, msg: 'Đã cập nhật config', modId });
});

// MOD STATUS
app.post('/api/mod/status', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const deviceId = resolveDeviceId(row);
  const rows = getFeatureRows.all(deviceId);
  const state = {};
  const configs = {};
  rows.forEach(r => {
    state[r.feature_id] = !!r.enabled;
    if (r.config) configs[r.feature_id] = JSON.parse(r.config);
  });
  state.configs = configs;
  res.json({ ok: true, state });
});

// INJECT
app.post('/api/inject', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const deviceId = resolveDeviceId(row);
  const enabledMods = getFeatureRows.all(deviceId).filter(r => r.enabled).map(r => r.feature_id);
  if (!enabledMods.length) return res.status(400).json({ ok: false, msg: 'Chưa bật mod nào trên server' });
  const sid = 'SID-' + crypto.randomBytes(8).toString('hex').toUpperCase();
  const expiresIn = 3600;
  const payload = {
    sid, game: p.data.game || 'unknown', mods: enabledMods,
    deviceId, issuedAt: Date.now(), expiresIn,
    signature: crypto.createHmac('sha256', TOKEN_SECRET).update(sid + '|' + deviceId).digest('hex')
  };
  const payloadBase64 = Buffer.from(JSON.stringify(payload)).toString('base64');
  auditLog('INJECT', { ip: req.ip, key: row.key, game: p.data.game, mods: enabledMods });
  bump('inject_total');
  res.json({ ok: true, sid, mods: enabledMods, expiresIn, payloadBase64 });
});

// CONFIG SAVE (compat)
app.post('/api/config/save', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  if (!p.data.config) return res.status(400).json({ ok: false, msg: 'Thiếu config' });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const deviceId = resolveDeviceId(row);
  db.prepare(`INSERT INTO configs (device_id, config, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(device_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`)
    .run(deviceId, JSON.stringify(p.data.config), Date.now());
  res.json({ ok: true, msg: 'Đã lưu config' });
});

// CONFIG LOAD (compat)
app.post('/api/config/load', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const deviceId = resolveDeviceId(row);
  const rowCfg = db.prepare('SELECT config, updated_at FROM configs WHERE device_id = ?').get(deviceId);
  if (!rowCfg) return res.json({ ok: true, config: null });
  res.json({ ok: true, config: JSON.parse(rowCfg.config), updatedAt: rowCfg.updated_at });
});

// DEVICE INFO (compat - POST)
app.post('/api/device-info', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!row.iccid || !row.meid) return res.json({ ok: true, bound: false });
  res.json({
    ok: true, bound: true,
    deviceId: makeDeviceId(row.iccid, row.meid),
    deviceName: row.device_name,
    iccidMasked: maskId(row.iccid),
    meidMasked: maskId(row.meid),
    registeredAt: row.registered_at,
    plan: row.plan,
    hardLock: !!row.hard_lock,
    changeCount: row.change_count,
    maxChanges: row.max_changes,
    remainChanges: remainChanges(row),
    renewCount: row.renew_count,
    lastRenewAt: row.last_renew_at
  });
});

// REFRESH KEY (compat)
app.post('/api/refresh-key', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const tokens = issueTokens(row);
  res.json({ ok: true, ...tokens, expire: new Date(row.expires_at).getTime(), plan: row.plan });
});

/* =====================================================================
 * 12. ADMIN ROUTES
 * ===================================================================== */
const admin = express.Router();
admin.use(adminLimiter, requireAdmin);

admin.post('/unbind', validate(S.unbind), (req, res) => {
  const row = q.getKey.get(req.body.key);
  if (!row) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  if (!row.iccid) return res.json({ ok: true, msg: 'Chưa liên kết' });
  const oldDeviceId = makeDeviceId(row.iccid, row.meid);
  db.transaction(() => {
    addHistory(row.key, 'UNBIND', { deviceId: oldDeviceId, hardLock: !!row.hard_lock });
    q.unbind.run(row.key);
    if (req.body.resetHardLock === true) { q.setHardLock.run(0, row.key); addHistory(row.key, 'RESET_HARDLOCK'); }
  })();
  auditLog('UNBIND', { ip: req.ip, key: row.key });
  res.json({ ok: true, msg: 'Đã unbind', oldDeviceId, hardLock: req.body.resetHardLock === true ? false : !!row.hard_lock });
});

admin.post('/set-hardlock', validate(S.setHardLock), (req, res) => {
  const row = q.getKey.get(req.body.key);
  if (!row) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  q.setHardLock.run(req.body.hardLock ? 1 : 0, row.key);
  addHistory(row.key, 'SET_HARDLOCK', { from: !!row.hard_lock, to: req.body.hardLock });
  auditLog('SET_HARDLOCK', { ip: req.ip, key: row.key, to: req.body.hardLock });
  res.json({ ok: true, msg: `Đã ${req.body.hardLock ? 'bật' : 'tắt'} khóa cứng`, hardLock: req.body.hardLock });
});

admin.post('/reset-changes', validate(S.key), (req, res) => {
  const row = q.getKey.get(req.body.key);
  if (!row) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  q.resetChanges.run(row.key);
  addHistory(row.key, 'RESET_CHANGES');
  res.json({ ok: true, msg: 'Đã reset' });
});

admin.post('/renew', validate(S.renew), (req, res) => {
  const row = q.getKey.get(req.body.key);
  if (!row) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  const base = row.expires_at ? Math.max(Date.now(), new Date(row.expires_at).getTime()) : Date.now();
  const newExp = new Date(base + req.body.addDays * 86400000).toISOString();
  q.renew.run({ key: row.key, add: req.body.addDays, newExp, now: new Date().toISOString() });
  addHistory(row.key, 'RENEW', { addDays: req.body.addDays, newExpiresAt: newExp });
  auditLog('RENEW', { ip: req.ip, key: row.key, addDays: req.body.addDays });
  const fresh = q.getKey.get(row.key);
  res.json({ ok: true, msg: `Đã cộng ${req.body.addDays} ngày`, expiresAt: fresh.expires_at, renewCount: fresh.renew_count });
});

admin.post('/list-keys', validate(S.listKeys), (req, res) => {
  const { filter, limit, offset } = req.body;
  const now = new Date().toISOString();
  const conds = { active: 'expires_at > @now', expired: 'expires_at <= @now', unbound: 'iccid IS NULL', bound: 'iccid IS NOT NULL', hardlock: 'hard_lock = 1' };
  const where = filter ? `WHERE ${conds[filter]}` : '';
  const total = db.prepare(`SELECT COUNT(*) c FROM keys ${where}`).get({ now }).c;
  const rows = db.prepare(`SELECT * FROM keys ${where} ORDER BY created_at DESC LIMIT @limit OFFSET @offset`).all({ now, limit, offset });
  res.json({
    ok: true, total,
    keys: rows.map(k => ({
      key: k.key, plan: k.plan, used: !!k.used, hardLock: !!k.hard_lock,
      bound: !!k.iccid, deviceName: k.device_name, deviceId: makeDeviceId(k.iccid, k.meid),
      expiresAt: k.expires_at,
      remainDays: k.expires_at ? Math.max(0, Math.ceil((new Date(k.expires_at).getTime() - Date.now()) / 86400000)) : null,
      changeCount: k.change_count, maxChanges: k.max_changes, registeredAt: k.registered_at,
      renewCount: k.renew_count, lastRenewAt: k.last_renew_at
    }))
  });
});

admin.post('/gen-keys', validate(S.genKeys), (req, res) => {
  const { count, plan, durationDays, hardLock, maxChanges, prefix } = req.body;
  const createdAt = new Date().toISOString();
  const created = [];
  db.transaction(() => {
    let attempts = 0;
    while (created.length < count && attempts < count * 10) {
      attempts++;
      const key = generateKeyString(prefix, plan);
      const r = q.insertKey.run({ key, plan, durationDays, maxChanges: hardLock ? 0 : maxChanges, hardLock: hardLock ? 1 : 0, createdAt });
      if (r.changes === 1) created.push(key);
    }
  })();
  auditLog('GEN_KEYS', { ip: req.ip, count: created.length, plan });
  res.json({ ok: true, msg: `Đã tạo ${created.length} key`, count: created.length, keys: created });
});

admin.post('/delete-keys', validate(S.deleteKeys), (req, res) => {
  let removed = 0;
  db.transaction(() => { req.body.keys.forEach(k => { removed += q.deleteKey.run(k).changes; }); })();
  auditLog('DELETE_KEYS', { ip: req.ip, count: removed });
  res.json({ ok: true, msg: `Đã xóa ${removed} key`, removed, remain: db.prepare('SELECT COUNT(*) c FROM keys').get().c });
});

admin.post('/key-history', validate(S.key), (req, res) => {
  const rows = db.prepare('SELECT action, data, at FROM key_history WHERE key = ? ORDER BY id DESC LIMIT 200').all(req.body.key);
  res.json({ ok: true, history: rows.map(r => ({ action: r.action, data: r.data ? JSON.parse(r.data) : null, at: r.at })) });
});

admin.post('/feature-set', validate(S.adminFeature), (req, res) => {
  const { deviceId, featureId, enabled, config } = req.body;
  if (!FEATURES[featureId]) return res.status(400).json({ ok: false, msg: 'Tính năng không tồn tại' });
  upsertFeature.run({ deviceId, featureId, enabled: enabled ? 1 : 0, config: config ? JSON.stringify(config) : null, now: Date.now() });
  auditLog('ADMIN_FEATURE_SET', { ip: req.ip, deviceId, featureId, enabled });
  res.json({ ok: true, msg: 'Đã cập nhật', deviceId, featureId, enabled });
});

admin.post('/feature-list', validate(z.object({ deviceId: z.string().min(10).max(32) })), (req, res) => {
  const rows = getFeatureRows.all(req.body.deviceId);
  res.json({ ok: true, features: rows.map(r => ({ featureId: r.feature_id, enabled: !!r.enabled, config: r.config ? JSON.parse(r.config) : null })) });
});

admin.post('/stats', (req, res) => {
  const now = new Date().toISOString();
  const one = (sql, ...p) => db.prepare(sql).get(...p).c;
  const byPlan = Object.fromEntries(db.prepare('SELECT plan, COUNT(*) c FROM keys GROUP BY plan').all().map(r => [r.plan, r.c]));
  const topCategories = db.prepare('SELECT category, COUNT(*) c FROM matches GROUP BY category ORDER BY c DESC LIMIT 10').all();
  res.json({
    ok: true,
    total: one('SELECT COUNT(*) c FROM keys'),
    active: one('SELECT COUNT(*) c FROM keys WHERE expires_at > ?', now),
    expired: one('SELECT COUNT(*) c FROM keys WHERE expires_at <= ?', now),
    unused: one('SELECT COUNT(*) c FROM keys WHERE used = 0'),
    bound: one('SELECT COUNT(*) c FROM keys WHERE iccid IS NOT NULL'),
    hardLocked: one('SELECT COUNT(*) c FROM keys WHERE hard_lock = 1'),
    byPlan, uptime: Math.floor(process.uptime()),
    totalMatches: one('SELECT COUNT(*) c FROM matches'),
    totalReplays: one('SELECT COUNT(*) c FROM replays'),
    revokedTokens: one('SELECT COUNT(*) c FROM revoked_tokens'),
    topCategories,
    requests: metrics.requests, errors: metrics.errors,
    counters: metrics.counters
  });
});

admin.post('/backup', (req, res) => {
  const tables = {};
  Object.keys(TABLE_COLUMNS).forEach(t => { tables[t] = db.prepare(`SELECT * FROM ${t}`).all(); });
  auditLog('BACKUP', { ip: req.ip });
  res.json({ ok: true, backup: { version: VERSION, timestamp: new Date().toISOString(), tables } });
});

admin.post('/restore', express.json({ limit: '50mb' }), validate(S.restore), (req, res) => {
  const { tables } = req.body.backup;
  if (!Array.isArray(tables.keys)) return res.status(400).json({ ok: false, msg: 'Backup thiếu bảng keys' });

  try {
    for (const [table, cols] of Object.entries(TABLE_COLUMNS)) {
      const rows = tables[table] || [];
      if (!Array.isArray(rows)) throw new Error(`Bảng ${table} không phải mảng`);
      rows.slice(0, 5).forEach(r => { if (typeof r !== 'object') throw new Error(`Bảng ${table} có row không hợp lệ`); });
    }
  } catch (e) {
    return res.status(400).json({ ok: false, msg: 'Backup không hợp lệ: ' + e.message });
  }

  try {
    db.transaction(() => {
      for (const [table, cols] of Object.entries(TABLE_COLUMNS)) {
        db.prepare(`DELETE FROM ${table}`).run();
        const ins = db.prepare(`INSERT INTO ${table} (${cols.join(',')}) VALUES (${cols.map(c => '@' + c).join(',')})`);
        for (const row of tables[table] || []) {
          ins.run(Object.fromEntries(cols.map(c => [c, row[c] === undefined ? null : row[c]])));
        }
      }
    })();
  } catch (e) {
    console.error('[RESTORE] failed:', e.message);
    return res.status(500).json({ ok: false, msg: 'Restore thất bại: ' + e.message });
  }
  auditLog('RESTORE', { ip: req.ip });
  res.json({ ok: true, msg: 'Đã restore' });
});

app.use('/api/admin', admin);

/* =====================================================================
 * 13. METRICS
 * ===================================================================== */
app.get('/metrics', (req, res) => {
  const now = new Date().toISOString();
  const lines = [
    '# HELP license_server_uptime_seconds Server uptime',
    '# TYPE license_server_uptime_seconds gauge',
    `license_server_uptime_seconds ${Math.floor((Date.now() - metrics.startAt) / 1000)}`,
    '# HELP license_server_requests_total Total requests',
    '# TYPE license_server_requests_total counter',
    `license_server_requests_total ${metrics.requests}`,
    '# HELP license_server_errors_total Total 5xx responses',
    '# TYPE license_server_errors_total counter',
    `license_server_errors_total ${metrics.errors}`,
    '# HELP license_server_keys_total Total keys',
    '# TYPE license_server_keys_total gauge',
    `license_server_keys_total ${db.prepare('SELECT COUNT(*) c FROM keys').get().c}`,
    '# HELP license_server_keys_active Active keys',
    '# TYPE license_server_keys_active gauge',
    `license_server_keys_active ${db.prepare('SELECT COUNT(*) c FROM keys WHERE expires_at > ?').get(now).c}`,
    '# HELP license_server_matches_total Total matches',
    '# TYPE license_server_matches_total counter',
    `license_server_matches_total ${db.prepare('SELECT COUNT(*) c FROM matches').get().c}`
  ];
  for (const [k, v] of Object.entries(metrics.counters)) {
    lines.push(`license_server_counter{name="${k}"} ${v}`);
  }
  res.set('Content-Type', 'text/plain; version=0.0.4');
  res.send(lines.join('\n') + '\n');
});

/* =====================================================================
 * 14. STATUS, 404, ERROR HANDLER
 * ===================================================================== */
app.get('/api/status', (req, res) => {
  res.json({
    online: true, version: VERSION,
    uptime: Math.floor(process.uptime()),
    serverTime: new Date().toISOString(),
    totalKeys: db.prepare('SELECT COUNT(*) c FROM keys').get().c,
    totalMatches: db.prepare('SELECT COUNT(*) c FROM matches').get().c
  });
});
app.get('/healthz', (req, res) => res.json({ ok: true }));

app.use((req, res) => res.status(404).json({ ok: false, msg: 'Không tìm thấy route' }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ ok: false, msg: 'JSON không hợp lệ' });
  if (err.type === 'entity.too.large')   return res.status(413).json({ ok: false, msg: 'Body quá lớn' });
  console.error('[ERROR]', err.message);
  res.status(500).json({ ok: false, msg: 'Lỗi máy chủ' });
});

/* =====================================================================
 * 15. DỌN DẸP & START
 * ===================================================================== */
const purge = () => {
  const cutoff30d = new Date(Date.now() - 30 * 86400000).toISOString();
  const r1 = db.prepare('DELETE FROM keys WHERE expires_at IS NOT NULL AND expires_at < ?').run(cutoff30d);
  const r2 = q.purgeRevoked.run(Math.floor(Date.now() / 1000) - 86400);
  if (r1.changes) console.log(`[CLEANUP] Xóa ${r1.changes} key hết hạn > 30 ngày`);
  if (r2.changes) console.log(`[CLEANUP] Xóa ${r2.changes} revoked token hết hạn`);
};
const purgeTimer = setInterval(purge, 6 * 60 * 60 * 1000);
purgeTimer.unref();

const checkpointTimer = setInterval(() => {
  try { db.pragma('wal_checkpoint(TRUNCATE)'); } catch (e) { console.error('[WAL] checkpoint:', e.message); }
}, 60 * 60 * 1000);
checkpointTimer.unref();

const server = app.listen(PORT, '0.0.0.0', () => {
  const n = t => db.prepare(`SELECT COUNT(*) c FROM ${t}`).get().c;
  console.log('==================================================');
  console.log(`  🚀 License Server v${VERSION} (FULL COMPAT)`);
  console.log(`  📡 Port: ${PORT} | Env: ${NODE_ENV}`);
  console.log(`  💾 DB: ${DB_PATH}`);
  console.log(`  📊 Keys: ${n('keys')} | Matches: ${n('matches')} | Replays: ${n('replays')}`);
  console.log('==================================================');
  console.log('👉 Đang chờ App kết nối...');
  console.log('🔑 Demo keys: DEMO-VIP-0001 | DEMO-PRO-0001 | ASTRA-VIP-8888');
});

function shutdown(signal) {
  console.log(`\n${signal} received, shutting down...`);
  server.close(() => {
    try { db.pragma('wal_checkpoint(TRUNCATE)'); db.close(); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGINT',  () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('uncaughtException',  e => { console.error('[FATAL]', e); process.exit(1); });
process.on('unhandledRejection', e => console.error('[REJECT]', e));
