'use strict';
/* =====================================================================
 * License Server v6.0.0 — ASTRA GAME MOD EDITION (DB-DRIVEN CATALOG)
 * =====================================================================
 * - Toàn bộ games/mods/overrides lưu trong DB, không hardcode
 * - Admin thêm/sửa/tắt mod cho từng game qua API, không cần restart
 * - Per-game per-mod: plan, config, version, daily limit, note
 * - Backward compatible với v6 client (auth, inject, toggle, ...)
 * ===================================================================== */

const express     = require('express');
const crypto      = require('crypto');
const path        = require('path');
const fs          = require('fs');
const http        = require('http');
const https       = require('https');
const net         = require('net');
const tls         = require('tls');
const cors        = require('cors');
const helmet      = require('helmet');
const compression = require('compression');
const rateLimit   = require('express-rate-limit');
const jwt         = require('jsonwebtoken');
const bcrypt      = require('bcryptjs');
const Database    = require('better-sqlite3');
const { z }       = require('zod');

/* =====================================================================
 * 0. CONFIG
 * ===================================================================== */
const VERSION   = '6.0.0';
const PORT      = Number(process.env.PORT) || 3000;
const NODE_ENV  = process.env.NODE_ENV || 'development';
const IS_PROD   = NODE_ENV === 'production';

const ADMIN_SECRET = process.env.ADMIN_SECRET;
const TOKEN_SECRET = process.env.TOKEN_SECRET;
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || null;
const ACCESS_TTL   = process.env.ACCESS_TTL  || '12h';
const REFRESH_TTL  = process.env.REFRESH_TTL || '30d';
const DB_PATH      = process.env.DB_PATH || path.join(__dirname, 'data.db');
const LOG_DIR      = process.env.LOG_DIR || path.dirname(DB_PATH);
const BACKUP_DIR   = process.env.BACKUP_DIR || path.join(LOG_DIR, 'backups');
const AUDIT_FILE   = path.join(LOG_DIR, 'audit.log');
const CORS_ORIGINS = (process.env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
const TLS_CERT     = process.env.TLS_CERT;
const TLS_KEY      = process.env.TLS_KEY;
const WEBHOOK_URL  = process.env.WEBHOOK_URL || null;
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || null;
const DEVICE_ID_VERSION = 'v1';

const WEAK_SECRETS = new Set([
  'MySuperSecretAdminKey2024',
  'MySuperSecretTokenKey2024ForJWTSigning'
]);

function fatal(msg) { console.error('FATAL:', msg); process.exit(1); }

if (IS_PROD) {
  if (!ADMIN_SECRET) fatal('ADMIN_SECRET bắt buộc trong production');
  if (!TOKEN_SECRET) fatal('TOKEN_SECRET bắt buộc trong production');
  if (!CORS_ORIGINS.length) fatal('CORS_ORIGINS bắt buộc trong production');
}
if (!ADMIN_SECRET || WEAK_SECRETS.has(ADMIN_SECRET)) {
  if (IS_PROD) fatal('ADMIN_SECRET yếu/không hợp lệ');
  process.env.ADMIN_SECRET = ADMIN_SECRET || crypto.randomBytes(32).toString('hex');
  console.warn('⚠️  ADMIN_SECRET mặc định bị cấm — đã tạo ngẫu nhiên (chỉ dùng dev)');
}
if (!TOKEN_SECRET || WEAK_SECRETS.has(TOKEN_SECRET)) {
  if (IS_PROD) fatal('TOKEN_SECRET yếu/không hợp lệ');
  process.env.TOKEN_SECRET = TOKEN_SECRET || crypto.randomBytes(48).toString('hex');
  console.warn('⚠️  TOKEN_SECRET mặc định bị cấm — đã tạo ngẫu nhiên (chỉ dùng dev)');
}
if (process.env.ADMIN_SECRET.length < 16) fatal('ADMIN_SECRET phải >= 16 ký tự');
if (process.env.TOKEN_SECRET.length < 32) fatal('TOKEN_SECRET phải >= 32 ký tự');
[LOG_DIR, BACKUP_DIR].forEach(d => { if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true }); });

/* =====================================================================
 * 1. LOGGER
 * ===================================================================== */
function log(level, msg, meta = {}) {
  const line = JSON.stringify({ t: new Date().toISOString(), level, msg, ...meta });
  if (level === 'error' || level === 'fatal') console.error(line);
  else if (level === 'warn') console.warn(line);
  else console.log(line);
}
const logInfo = (m, x) => log('info',  m, x);
const logWarn = (m, x) => log('warn',  m, x);
const logErr  = (m, x) => log('error', m, x);

/* =====================================================================
 * 2. DATABASE
 * ===================================================================== */
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');
db.pragma('synchronous = NORMAL');

db.exec(`
CREATE TABLE IF NOT EXISTS keys (
  key TEXT PRIMARY KEY, plan TEXT NOT NULL, duration_days INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0, expires_at TEXT, iccid TEXT, meid TEXT,
  device_name TEXT, hwid TEXT, registered_at TEXT,
  device_id_version TEXT NOT NULL DEFAULT 'v1',
  change_count INTEGER NOT NULL DEFAULT 0, max_changes INTEGER NOT NULL DEFAULT 3,
  hard_lock INTEGER NOT NULL DEFAULT 0, created_at TEXT,
  renew_count INTEGER NOT NULL DEFAULT 0, last_renew_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_keys_device ON keys(iccid, meid) WHERE iccid IS NOT NULL AND meid IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_keys_expires ON keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_keys_created ON keys(created_at);

CREATE TABLE IF NOT EXISTS key_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL,
  action TEXT NOT NULL, data TEXT, at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_key ON key_history(key, id DESC);

CREATE TABLE IF NOT EXISTS matches (
  id TEXT PRIMARY KEY, device_id TEXT NOT NULL, device_name TEXT, plan TEXT,
  category TEXT NOT NULL, result TEXT NOT NULL,
  kills INTEGER NOT NULL DEFAULT 0, deaths INTEGER NOT NULL DEFAULT 0,
  assists INTEGER NOT NULL DEFAULT 0, duration INTEGER NOT NULL DEFAULT 0,
  session_id TEXT, timestamp INTEGER NOT NULL, idempotency_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_matches_device ON matches(device_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_matches_time   ON matches(timestamp);
CREATE INDEX IF NOT EXISTS idx_matches_cat    ON matches(category, timestamp DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_matches_idem
  ON matches(device_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS replays (
  id TEXT PRIMARY KEY, match_id TEXT NOT NULL, device_id TEXT NOT NULL,
  events TEXT NOT NULL, timestamp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_replays_device ON replays(device_id, timestamp DESC);

CREATE TABLE IF NOT EXISTS configs (
  device_id TEXT PRIMARY KEY, config TEXT NOT NULL, updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS features (
  device_id TEXT NOT NULL, feature_id TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0, config TEXT, updated_at INTEGER NOT NULL,
  PRIMARY KEY (device_id, feature_id)
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
  jti TEXT PRIMARY KEY, exp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_exp ON revoked_tokens(exp);

CREATE TABLE IF NOT EXISTS proxies (
  id TEXT PRIMARY KEY, protocol TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
  username TEXT, password TEXT, label TEXT,
  weight INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1,
  require_plan TEXT NOT NULL DEFAULT 'PRO',
  health TEXT NOT NULL DEFAULT 'unknown', last_check INTEGER, latency_ms INTEGER,
  success_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proxies_enabled ON proxies(enabled, require_plan);

CREATE TABLE IF NOT EXISTS proxy_whitelist (
  key TEXT NOT NULL, ip TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (key, ip)
);

CREATE TABLE IF NOT EXISTS proxy_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, proxy_id TEXT NOT NULL,
  target_host TEXT NOT NULL, status INTEGER, latency_ms INTEGER, at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_proxy_usage_key ON proxy_usage(key, at DESC);

CREATE TABLE IF NOT EXISTS proxy_sticky (
  key TEXT PRIMARY KEY, proxy_id TEXT NOT NULL, expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS presets (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT, game TEXT NOT NULL,
  mods TEXT NOT NULL, require_plan TEXT NOT NULL DEFAULT 'PRO', created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_presets_game ON presets(game, require_plan);

CREATE TABLE IF NOT EXISTS announcements (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL,
  level TEXT NOT NULL DEFAULT 'info', target TEXT NOT NULL DEFAULT 'all',
  starts_at INTEGER NOT NULL, expires_at INTEGER, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ann_time ON announcements(starts_at, expires_at);

CREATE TABLE IF NOT EXISTS injections (
  sid TEXT PRIMARY KEY, key TEXT NOT NULL, device_id TEXT NOT NULL,
  game TEXT NOT NULL, mods TEXT NOT NULL, signature TEXT NOT NULL, ip TEXT,
  expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inject_key ON injections(key, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inject_exp ON injections(expires_at);

CREATE TABLE IF NOT EXISTS crash_reports (
  id TEXT PRIMARY KEY, key TEXT, device_id TEXT, app_version TEXT, game TEXT,
  stack TEXT NOT NULL, context TEXT, created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_crash_time ON crash_reports(created_at DESC);

CREATE TABLE IF NOT EXISTS app_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, platform TEXT NOT NULL, version TEXT NOT NULL,
  download_url TEXT NOT NULL, notes TEXT, force_update INTEGER NOT NULL DEFAULT 0,
  min_supported TEXT NOT NULL, created_at INTEGER NOT NULL,
  UNIQUE(platform, version)
);

CREATE TABLE IF NOT EXISTS kill_switch (
  id TEXT PRIMARY KEY, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mod_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, device_id TEXT, game TEXT,
  feature_id TEXT NOT NULL, enabled INTEGER NOT NULL, at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mod_usage ON mod_usage(feature_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_mod_usage_key ON mod_usage(key, at DESC);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT NOT NULL, feature_id TEXT NOT NULL, window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (key, feature_id, window_start)
);

CREATE TABLE IF NOT EXISTS key_rate_limits (
  key TEXT NOT NULL, window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (key, window_start)
);
CREATE INDEX IF NOT EXISTS idx_krl_window ON key_rate_limits(window_start);

-- ===== CATALOG =====
CREATE TABLE IF NOT EXISTS games (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  package_name TEXT,
  version TEXT NOT NULL DEFAULT '1.0.0',
  min_app_version TEXT NOT NULL DEFAULT '1.0.0',
  enabled INTEGER NOT NULL DEFAULT 1,
  metadata TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mods (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  default_plan TEXT NOT NULL DEFAULT 'FREE',
  config_schema TEXT NOT NULL DEFAULT '{}',
  price_vnd INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS game_mods (
  game_id TEXT NOT NULL,
  mod_id TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  require_plan TEXT,
  config_override TEXT,
  min_app_version TEXT,
  max_daily_uses INTEGER NOT NULL DEFAULT 0,
  note TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (game_id, mod_id),
  FOREIGN KEY (game_id) REFERENCES games(id) ON DELETE CASCADE,
  FOREIGN KEY (mod_id) REFERENCES mods(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_game_mods_game ON game_mods(game_id, enabled);
CREATE INDEX IF NOT EXISTS idx_game_mods_mod ON game_mods(mod_id);

CREATE TABLE IF NOT EXISTS mod_daily_usage (
  key TEXT NOT NULL, mod_id TEXT NOT NULL, game_id TEXT NOT NULL,
  day TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (key, mod_id, game_id, day)
);
CREATE INDEX IF NOT EXISTS idx_mod_daily ON mod_daily_usage(day);
`);

/* =====================================================================
 * 3. SEED CATALOG (idempotent)
 * ===================================================================== */
function seedCatalog() {
  const now = Date.now();
  const tx = db.transaction(() => {
    const insGame = db.prepare(`INSERT OR IGNORE INTO games
      (id, name, package_name, version, min_app_version, enabled, metadata, created_at, updated_at)
      VALUES (@id, @name, @package_name, @version, @minAppVersion, 1, NULL, @now, @now)`);
    [
      { id: 'freefire',              name: 'Free Fire',           package_name: 'com.dts.freefireth',                  version: '1.100.0', minAppVersion: '1.0.0' },
      { id: 'com.garena.game.kgvn',  name: 'Free Fire VN',        package_name: 'com.garena.game.kgvn',                version: '1.100.0', minAppVersion: '1.0.0' },
      { id: 'com.dts.freefireth',    name: 'Free Fire MAX',       package_name: 'com.dts.freefireth',                  version: '2.100.0', minAppVersion: '1.0.0' },
      { id: 'pubgm',                 name: 'PUBG Mobile',         package_name: 'com.tencent.ig',                      version: '3.2.0',   minAppVersion: '1.0.0' },
      { id: 'codm',                  name: 'COD Mobile',          package_name: 'com.activision.callofduty.shooter',   version: '1.0.45',  minAppVersion: '1.0.0' },
      { id: 'mlbb',                  name: 'Mobile Legends',      package_name: 'com.mobile.legends',                  version: '1.8.50',  minAppVersion: '1.0.0' },
      { id: 'lolm',                  name: 'LoL: Wild Rift',      package_name: 'com.riotgames.league.wildrift',       version: '5.0.0',   minAppVersion: '1.0.0' }
    ].forEach(g => insGame.run({ ...g, now }));

    const insMod = db.prepare(`INSERT OR IGNORE INTO mods
      (id, category, description, default_plan, config_schema, price_vnd, enabled, created_at, updated_at)
      VALUES (@id, @category, @description, @defaultPlan, @schema, @price, 1, @now, @now)`);
    [
      { id: 'basic',       category: 'core',     description: 'Tính năng cơ bản',        defaultPlan: 'FREE', schema: '{}', price: 0 },
      { id: 'analytics',   category: 'core',     description: 'Thống kê nâng cao',       defaultPlan: 'PRO',  schema: '{}', price: 0 },
      { id: 'export',      category: 'core',     description: 'Xuất dữ liệu',            defaultPlan: 'PRO',  schema: '{}', price: 0 },
      { id: 'priority',    category: 'core',     description: 'Hỗ trợ ưu tiên',          defaultPlan: 'VIP',  schema: '{}', price: 0 },
      { id: 'advanced',    category: 'core',     description: 'Công cụ nâng cao',        defaultPlan: 'VIP',  schema: '{}', price: 0 },
      { id: 'proxy_http',  category: 'proxy',    description: 'Forward HTTP/HTTPS proxy', defaultPlan: 'PRO',  schema: '{}', price: 0 },
      { id: 'proxy_socks', category: 'proxy',    description: 'SOCKS5 relay',            defaultPlan: 'VIP',  schema: '{}', price: 0 },
      { id: 'proxy_rotate',category: 'proxy',    description: 'Rotate upstream pool',    defaultPlan: 'VIP',  schema: '{}', price: 0 },
      { id: 'speed',       category: 'movement', description: 'Speedhack',               defaultPlan: 'FREE', schema: JSON.stringify({ speed: { type: 'number', min: 1, max: 10, default: 2 } }), price: 0 },
      { id: 'wallhack',    category: 'visual',   description: 'Wallhack / Xuyên tường',  defaultPlan: 'PRO',  schema: JSON.stringify({ color: { type: 'string', default: '#ff0000' }, opacity: { type: 'number', min: 0, max: 1, default: 0.7 } }), price: 50000 },
      { id: 'aimbot',      category: 'combat',   description: 'Aimbot tự động',          defaultPlan: 'VIP',  schema: JSON.stringify({ fov: { type: 'number', min: 10, max: 360, default: 90 }, smooth: { type: 'number', min: 0, max: 1, default: 0.5 }, targetPart: { type: 'string', enum: ['head','body','auto'], default: 'head' } }), price: 100000 },
      { id: 'norecoil',    category: 'combat',   description: 'No Recoil',               defaultPlan: 'PRO',  schema: JSON.stringify({ strength: { type: 'number', min: 0, max: 100, default: 100 } }), price: 50000 },
      { id: 'magicbullet', category: 'combat',   description: 'Magic Bullet',            defaultPlan: 'VIP',  schema: '{}', price: 100000 },
      { id: 'fly',         category: 'movement', description: 'Fly Hack',                defaultPlan: 'VIP',  schema: JSON.stringify({ height: { type: 'number', min: 1, max: 1000, default: 100 } }), price: 100000 },
      { id: 'antiban',     category: 'security', description: 'Anti-Ban',                defaultPlan: 'PRO',  schema: JSON.stringify({ aggressive: { type: 'boolean', default: true } }), price: 50000 },
      { id: 'esp',         category: 'visual',   description: 'ESP / Xuyên thấu',        defaultPlan: 'PRO',  schema: JSON.stringify({ box: { type: 'boolean', default: true }, name: { type: 'boolean', default: true }, distance: { type: 'boolean', default: true } }), price: 50000 },
      { id: 'fastfire',    category: 'combat',   description: 'Fast Fire Rate',          defaultPlan: 'PRO',  schema: JSON.stringify({ multiplier: { type: 'number', min: 1, max: 5, default: 2 } }), price: 50000 },
      { id: 'zoom',        category: 'visual',   description: 'Zoom Xa',                 defaultPlan: 'FREE', schema: JSON.stringify({ level: { type: 'number', min: 1, max: 8, default: 3 } }), price: 0 },
      { id: 'radar',       category: 'visual',   description: 'Radar Mini-map',          defaultPlan: 'VIP',  schema: JSON.stringify({ showEnemy: { type: 'boolean', default: true } }), price: 100000 },
      { id: 'unlockall',   category: 'cosmetic', description: 'Unlock All Skin',         defaultPlan: 'VIP',  schema: JSON.stringify({ allSkins: { type: 'boolean', default: true } }), price: 150000 }
    ].forEach(m => insMod.run({ ...m, now }));

    const insGM = db.prepare(`INSERT OR IGNORE INTO game_mods
      (game_id, mod_id, enabled, require_plan, config_override, min_app_version, max_daily_uses, note, created_at, updated_at)
      VALUES (@gameId, @modId, 1, @requirePlan, NULL, NULL, @maxDaily, NULL, @now, @now)`);

    // Map mod → games (dùng đúng dữ liệu v6)
    const map = {
      'speed':       ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm','mlbb'],
      'wallhack':    ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm'],
      'aimbot':      ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm','mlbb'],
      'norecoil':    ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm'],
      'magicbullet': ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm'],
      'fly':         ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm'],
      'antiban':     ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm','mlbb','lolm'],
      'esp':         ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm','mlbb'],
      'fastfire':    ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm'],
      'zoom':        ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm','mlbb','lolm'],
      'radar':       ['freefire','com.garena.game.kgvn','com.dts.freefireth','pubgm','codm'],
      'unlockall':   ['freefire','com.garena.game.kgvn','com.dts.freefireth','mlbb','lolm']
    };
    // Override ví dụ: aimbot ở freefire yêu cầu PRO, max 100 lần/ngày
    const overrides = {
      'freefire:aimbot':       { requirePlan: 'PRO', maxDaily: 100 },
      'com.garena.game.kgvn:aimbot': { requirePlan: 'PRO', maxDaily: 100 },
      'com.dts.freefireth:aimbot':   { requirePlan: 'PRO', maxDaily: 100 },
      'mlbb:aimbot':           { requirePlan: 'VIP', maxDaily: 50 }
    };
    for (const [modId, games] of Object.entries(map)) {
      for (const gameId of games) {
        const ov = overrides[`${gameId}:${modId}`] || {};
        insGM.run({ gameId, modId, requirePlan: ov.requirePlan || null, maxDaily: ov.maxDaily || 0, now });
      }
    }
  });
  tx();
}
seedCatalog();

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
  logInfo('Seeded demo keys');
}

/* =====================================================================
 * 4. PREPARED STATEMENTS
 * ===================================================================== */
const q = {
  getKey:       db.prepare('SELECT * FROM keys WHERE key = ?'),
  findByDevice: db.prepare('SELECT * FROM keys WHERE iccid = ? AND meid = ? AND key != ?'),
  activate:     db.prepare('UPDATE keys SET used = 1, expires_at = ? WHERE key = ? AND used = 0'),
  bind:         db.prepare(`UPDATE keys SET iccid = @iccid, meid = @meid, device_name = @deviceName, hwid = @hwid, registered_at = @at, device_id_version = @ver WHERE key = @key`),
  rename:       db.prepare('UPDATE keys SET device_name = ? WHERE key = ?'),
  change:       db.prepare(`UPDATE keys SET iccid = @iccid, meid = @meid, device_name = @deviceName, device_id_version = @ver, change_count = change_count + 1 WHERE key = @key`),
  unbind:       db.prepare(`UPDATE keys SET iccid = NULL, meid = NULL, device_name = NULL, registered_at = NULL, change_count = 0 WHERE key = ?`),
  setHardLock:  db.prepare('UPDATE keys SET hard_lock = ? WHERE key = ?'),
  resetChanges: db.prepare('UPDATE keys SET change_count = 0 WHERE key = ?'),
  renew:        db.prepare(`UPDATE keys SET duration_days = duration_days + @add, expires_at = @newExp,
                              renew_count = renew_count + 1, last_renew_at = @now WHERE key = @key`),
  addHistory:   db.prepare('INSERT INTO key_history (key, action, data, at) VALUES (?, ?, ?, ?)'),
  insertKey:    db.prepare(`INSERT OR IGNORE INTO keys (key, plan, duration_days, max_changes, hard_lock, created_at)
                              VALUES (@key, @plan, @durationDays, @maxChanges, @hardLock, @createdAt)`),
  deleteKey:    db.prepare('DELETE FROM keys WHERE key = ?'),
  revokeToken:  db.prepare('INSERT OR IGNORE INTO revoked_tokens (jti, exp) VALUES (?, ?)'),
  isRevoked:    db.prepare('SELECT 1 FROM revoked_tokens WHERE jti = ?'),
  purgeRevoked: db.prepare('DELETE FROM revoked_tokens WHERE exp < ?'),

  insertProxy:  db.prepare(`INSERT INTO proxies (id, protocol, host, port, username, password, label, weight, enabled, require_plan, created_at)
                            VALUES (@id, @protocol, @host, @port, @username, @password, @label, @weight, @enabled, @requirePlan, @createdAt)`),
  getProxy:     db.prepare('SELECT * FROM proxies WHERE id = ?'),
  deleteProxy:  db.prepare('DELETE FROM proxies WHERE id = ?'),
  updateProxy:  db.prepare(`UPDATE proxies SET enabled = COALESCE(@enabled, enabled),
                              weight = COALESCE(@weight, weight),
                              require_plan = COALESCE(@requirePlan, require_plan),
                              label = COALESCE(@label, label) WHERE id = @id`),
  listProxies:  db.prepare('SELECT * FROM proxies ORDER BY created_at DESC'),
  listEnabled:  db.prepare('SELECT * FROM proxies WHERE enabled = 1'),
  setHealth:    db.prepare('UPDATE proxies SET health = ?, last_check = ?, latency_ms = ?, success_count = success_count + ?, fail_count = fail_count + ? WHERE id = ?'),
  whitelistByKey: db.prepare('SELECT ip FROM proxy_whitelist WHERE key = ?'),
  addWhitelist: db.prepare('INSERT OR IGNORE INTO proxy_whitelist (key, ip, created_at) VALUES (?, ?, ?)'),
  clearWhitelist: db.prepare('DELETE FROM proxy_whitelist WHERE key = ?'),
  logUsage:     db.prepare('INSERT INTO proxy_usage (key, proxy_id, target_host, status, latency_ms, at) VALUES (?, ?, ?, ?, ?, ?)'),
  getSticky:    db.prepare('SELECT * FROM proxy_sticky WHERE key = ?'),
  setSticky:    db.prepare('INSERT OR REPLACE INTO proxy_sticky (key, proxy_id, expires_at) VALUES (?, ?, ?)'),

  insertPreset: db.prepare(`INSERT INTO presets (id, name, description, game, mods, require_plan, created_at)
                            VALUES (@id, @name, @description, @game, @mods, @requirePlan, @createdAt)`),
  getPreset:    db.prepare('SELECT * FROM presets WHERE id = ?'),
  listPresets:  db.prepare('SELECT * FROM presets ORDER BY created_at DESC'),
  deletePreset: db.prepare('DELETE FROM presets WHERE id = ?'),

  insertAnn:    db.prepare(`INSERT INTO announcements (id, title, body, level, target, starts_at, expires_at, created_at)
                            VALUES (@id, @title, @body, @level, @target, @startsAt, @expiresAt, @createdAt)`),
  listAnnActive: db.prepare(`SELECT * FROM announcements WHERE starts_at <= @now AND (expires_at IS NULL OR expires_at > @now) ORDER BY created_at DESC`),
  listAnnAll:   db.prepare('SELECT * FROM announcements ORDER BY created_at DESC LIMIT 100'),
  deleteAnn:    db.prepare('DELETE FROM announcements WHERE id = ?'),

  insertInject: db.prepare(`INSERT INTO injections (sid, key, device_id, game, mods, signature, ip, expires_at, used, created_at)
                            VALUES (@sid, @key, @deviceId, @game, @mods, @signature, @ip, @expiresAt, 0, @createdAt)`),
  getInject:    db.prepare('SELECT * FROM injections WHERE sid = ?'),
  markInjectUsed: db.prepare('UPDATE injections SET used = 1 WHERE sid = ?'),
  purgeInject:  db.prepare('DELETE FROM injections WHERE expires_at < ?'),

  insertCrash:  db.prepare(`INSERT INTO crash_reports (id, key, device_id, app_version, game, stack, context, created_at)
                            VALUES (@id, @key, @deviceId, @appVersion, @game, @stack, @context, @createdAt)`),
  listCrash:    db.prepare('SELECT * FROM crash_reports ORDER BY created_at DESC LIMIT ?'),

  insertAppVersion: db.prepare(`INSERT INTO app_versions (platform, version, download_url, notes, force_update, min_supported, created_at)
                                VALUES (@platform, @version, @downloadUrl, @notes, @forceUpdate, @minSupported, @createdAt)`),
  getLatestVersion: db.prepare('SELECT * FROM app_versions WHERE platform = ? ORDER BY created_at DESC LIMIT 1'),

  insertKill:   db.prepare(`INSERT INTO kill_switch (id, reason, enabled, created_at) VALUES (@id, @reason, 1, @createdAt)
                            ON CONFLICT(id) DO UPDATE SET reason = excluded.reason, enabled = 1, created_at = excluded.created_at`),
  disableKill:  db.prepare('UPDATE kill_switch SET enabled = 0 WHERE id = ?'),
  listKill:     db.prepare('SELECT * FROM kill_switch WHERE enabled = 1'),
  isKilled:     db.prepare("SELECT 1 FROM kill_switch WHERE id IN (?, 'ALL') AND enabled = 1"),

  logModUsage:  db.prepare('INSERT INTO mod_usage (key, device_id, game, feature_id, enabled, at) VALUES (?, ?, ?, ?, ?, ?)'),
  modUsageTop:  db.prepare('SELECT feature_id, COUNT(*) c FROM mod_usage WHERE at > ? GROUP BY feature_id ORDER BY c DESC LIMIT 20'),

  rlGet:        db.prepare('SELECT count FROM rate_limits WHERE key = ? AND feature_id = ? AND window_start = ?'),
  rlUpsert:     db.prepare(`INSERT INTO rate_limits (key, feature_id, window_start, count) VALUES (?, ?, ?, 1)
                            ON CONFLICT(key, feature_id, window_start) DO UPDATE SET count = count + 1`),
  rlPurge:      db.prepare('DELETE FROM rate_limits WHERE window_start < ?'),

  // ===== CATALOG =====
  getGame:      db.prepare('SELECT * FROM games WHERE id = ?'),
  listGames:    db.prepare('SELECT * FROM games ORDER BY name'),
  listGamesEnabled: db.prepare('SELECT * FROM games WHERE enabled = 1 ORDER BY name'),
  upsertGame:   db.prepare(`INSERT INTO games (id, name, package_name, version, min_app_version, enabled, metadata, created_at, updated_at)
    VALUES (@id, @name, @packageName, @version, @minAppVersion, @enabled, @metadata, @now, @now)
    ON CONFLICT(id) DO UPDATE SET name = excluded.name, package_name = excluded.package_name,
      version = excluded.version, min_app_version = excluded.min_app_version,
      enabled = excluded.enabled, metadata = excluded.metadata, updated_at = excluded.updated_at`),
  deleteGame:   db.prepare('DELETE FROM games WHERE id = ?'),

  getMod:       db.prepare('SELECT * FROM mods WHERE id = ?'),
  listMods:     db.prepare('SELECT * FROM mods ORDER BY id'),
  listModsEnabled: db.prepare('SELECT * FROM mods WHERE enabled = 1'),
  upsertMod:    db.prepare(`INSERT INTO mods (id, category, description, default_plan, config_schema, price_vnd, enabled, created_at, updated_at)
    VALUES (@id, @category, @description, @defaultPlan, @schema, @price, @enabled, @now, @now)
    ON CONFLICT(id) DO UPDATE SET category = excluded.category, description = excluded.description,
      default_plan = excluded.default_plan, config_schema = excluded.config_schema,
      price_vnd = excluded.price_vnd, enabled = excluded.enabled, updated_at = excluded.updated_at`),
  deleteMod:    db.prepare('DELETE FROM mods WHERE id = ?'),

  getGameMod:   db.prepare('SELECT * FROM game_mods WHERE game_id = ? AND mod_id = ?'),
  listGameMods: db.prepare(`SELECT gm.*, m.category, m.description, m.default_plan, m.config_schema, m.price_vnd, m.enabled AS mod_enabled
    FROM game_mods gm JOIN mods m ON m.id = gm.mod_id WHERE gm.game_id = ? ORDER BY m.id`),
  upsertGameMod: db.prepare(`INSERT INTO game_mods (game_id, mod_id, enabled, require_plan, config_override, min_app_version, max_daily_uses, note, created_at, updated_at)
    VALUES (@gameId, @modId, @enabled, @requirePlan, @configOverride, @minAppVersion, @maxDaily, @note, @now, @now)
    ON CONFLICT(game_id, mod_id) DO UPDATE SET enabled = excluded.enabled,
      require_plan = excluded.require_plan, config_override = excluded.config_override,
      min_app_version = excluded.min_app_version, max_daily_uses = excluded.max_daily_uses,
      note = excluded.note, updated_at = excluded.updated_at`),
  deleteGameMod: db.prepare('DELETE FROM game_mods WHERE game_id = ? AND mod_id = ?'),

  getDailyUsage: db.prepare('SELECT count FROM mod_daily_usage WHERE key = ? AND mod_id = ? AND game_id = ? AND day = ?'),
  incDailyUsage: db.prepare(`INSERT INTO mod_daily_usage (key, mod_id, game_id, day, count) VALUES (?, ?, ?, ?, 1)
    ON CONFLICT(key, mod_id, game_id, day) DO UPDATE SET count = count + 1`),
  purgeDailyUsage: db.prepare('DELETE FROM mod_daily_usage WHERE day < ?')
};

function addHistory(key, action, data) {
  q.addHistory.run(key, action, data ? JSON.stringify(data) : null, new Date().toISOString());
}
/* =====================================================================
 * 5. JTI CACHE + AUDIT + WEBHOOK
 * ===================================================================== */
class JtiCache {
  constructor(ttlMs = 5 * 60 * 1000) { this.map = new Map(); this.ttl = ttlMs; setInterval(() => this.sweep(), 60_000).unref(); }
  revoke(jti, exp) { if (!jti || !exp) return; this.map.set(jti, exp * 1000); q.revokeToken.run(jti, exp); }
  isRevoked(jti) {
    if (!jti) return false;
    const exp = this.map.get(jti);
    if (exp && exp > Date.now()) return true;
    if (exp) this.map.delete(jti);
    if (q.isRevoked.get(jti)) { this.map.set(jti, Date.now() + this.ttl); return true; }
    return false;
  }
  sweep() { const n = Date.now(); for (const [j, e] of this.map) if (e <= n) this.map.delete(j); }
}
const jtiCache = new JtiCache();
(function warmupJtiCache() {
  try {
    const rows = db.prepare('SELECT jti, exp FROM revoked_tokens WHERE exp > ?').all(Math.floor(Date.now() / 1000));
    rows.forEach(r => jtiCache.map.set(r.jti, r.exp * 1000));
    logInfo('jti cache warmup', { count: rows.length });
  } catch (e) { logErr('jti warmup', { err: e.message }); }
})();

const AUDIT_MAX_SIZE  = 10 * 1024 * 1024;
const AUDIT_MAX_FILES = 5;
let auditStream = fs.createWriteStream(AUDIT_FILE, { flags: 'a' });
auditStream.on('error', e => logErr('audit stream error', { err: e.message }));
function rotateAuditIfNeeded() {
  try {
    if (!fs.existsSync(AUDIT_FILE) || fs.statSync(AUDIT_FILE).size < AUDIT_MAX_SIZE) return;
    auditStream.end();
    for (let i = AUDIT_MAX_FILES - 1; i >= 1; i--) {
      const from = `${AUDIT_FILE}.${i}`, to = `${AUDIT_FILE}.${i + 1}`;
      if (fs.existsSync(from)) fs.renameSync(from, to);
    }
    fs.renameSync(AUDIT_FILE, `${AUDIT_FILE}.1`);
    auditStream = fs.createWriteStream(AUDIT_FILE, { flags: 'a' });
  } catch (e) { logErr('audit rotate', { err: e.message }); }
}
function auditLog(action, data) {
  auditStream.write(JSON.stringify({ t: new Date().toISOString(), action, ...data }) + '\n');
  if (auditStream.bytesWritten > AUDIT_MAX_SIZE) rotateAuditIfNeeded();
}
async function fireWebhook(event, payload) {
  if (!WEBHOOK_URL) return;
  try {
    const body = JSON.stringify({ event, timestamp: Date.now(), ...payload });
    const headers = { 'Content-Type': 'application/json' };
    if (WEBHOOK_SECRET) headers['X-Webhook-Signature'] = crypto.createHmac('sha256', WEBHOOK_SECRET).update(body).digest('hex');
    const u = new URL(WEBHOOK_URL);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request({ host: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname + u.search, method: 'POST', headers, timeout: 5000 }, r => r.resume());
    req.on('error', e => logWarn('webhook fail', { event, err: e.message }));
    req.on('timeout', () => req.destroy());
    req.write(body); req.end();
  } catch (e) { logWarn('webhook error', { err: e.message }); }
}

/* =====================================================================
 * 6. UTIL
 * ===================================================================== */
const PLAN_RANK = { FREE: 0, PRO: 1, VIP: 2 };
const canUsePlan = (plan, required) => (PLAN_RANK[plan] ?? 0) >= (PLAN_RANK[required] ?? 0);

function makeDeviceId(iccid, meid) {
  if (!iccid || !meid) return null;
  const h = crypto.createHmac('sha256', process.env.TOKEN_SECRET)
    .update(`${DEVICE_ID_VERSION}|${iccid}|${meid}`).digest('hex').substring(0, 16).toUpperCase();
  return `D${DEVICE_ID_VERSION}-${h}`;
}
function getHWID(req) {
  const h = req.headers['x-device-id'];
  if (!h || h.length < 16) return null;
  return crypto.createHash('sha256').update(h).digest('hex').substring(0, 32);
}
const isExpired = row => !!row.expires_at && Date.now() > new Date(row.expires_at).getTime();
function lookupKey(key) {
  const row = q.getKey.get(key);
  if (!row) return { status: 404, msg: 'Key không tồn tại' };
  if (!row.used) return { row, needsActivation: true };
  if (isExpired(row)) return { status: 403, msg: 'Key đã hết hạn', expiredAt: row.expires_at };
  return { row };
}
const maskId = s => s && s.length > 8 ? s.slice(0, 4) + '****' + s.slice(-4) : '****';
const remainChanges = row => row.hard_lock ? 0 : Math.max(0, row.max_changes - row.change_count);

function issueTokens(row) {
  const deviceId = makeDeviceId(row.iccid, row.meid) || 'UNBOUND_DEVICE';
  const jti = crypto.randomBytes(16).toString('hex');
  const accessToken = jwt.sign({ k: row.key, d: deviceId, jti, typ: 'access' }, process.env.TOKEN_SECRET, { expiresIn: ACCESS_TTL, algorithm: 'HS256' });
  const refreshToken = jwt.sign({ k: row.key, d: deviceId, jti: crypto.randomBytes(16).toString('hex'), typ: 'refresh' }, process.env.TOKEN_SECRET, { expiresIn: REFRESH_TTL, algorithm: 'HS256' });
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
function signInjection(sid, deviceId, game, expiresAt) {
  return crypto.createHmac('sha256', process.env.TOKEN_SECRET).update(`${sid}|${deviceId}|${game}|${expiresAt}`).digest('hex');
}

const metrics = { requests: 0, errors: 0, startAt: Date.now(), counters: {}, slow: 0 };
function bump(name) { metrics.counters[name] = (metrics.counters[name] || 0) + 1; }

/* =====================================================================
 * 7. CATALOG ENGINE (DB-driven)
 * ===================================================================== */
function getGame(id) {
  if (!id) return null;
  const g = q.getGame.get(id);
  if (!g) return null;
  return { ...g, metadata: g.metadata ? JSON.parse(g.metadata) : null };
}
function getMod(id) {
  const m = q.getMod.get(id);
  if (!m) return null;
  return { ...m, config_schema: JSON.parse(m.config_schema) };
}
// Mod hiệu lực của 1 game (đã merge override)
function getEffectiveModsForGame(gameId) {
  const rows = q.listGameMods.all(gameId);
  const out = [];
  for (const r of rows) {
    if (!r.enabled || !r.mod_enabled) continue;
    const schema = JSON.parse(r.config_schema);
    const override = r.config_override ? JSON.parse(r.config_override) : null;
    // Merge override lên schema gốc
    const mergedSchema = override ? deepMergeSchema(schema, override) : schema;
    out.push({
      id: r.mod_id,
      category: r.category,
      description: r.description,
      requiredPlan: r.require_plan || r.default_plan,
      configSchema: mergedSchema,
      priceVnd: r.price_vnd,
      maxDailyUses: r.max_daily_uses,
      minAppVersion: r.min_app_version,
      note: r.note
    });
  }
  return out;
}
function deepMergeSchema(base, over) {
  const out = JSON.parse(JSON.stringify(base || {}));
  for (const [k, v] of Object.entries(over || {})) {
    out[k] = { ...(out[k] || {}), ...v };
  }
  return out;
}
// Kiểm tra plan + daily limit cho 1 mod trong 1 game
function checkModAccess(row, gameId, modId) {
  const gm = q.getGameMod.get(gameId, modId);
  if (!gm) return { ok: false, msg: `Mod ${modId} không có trong game ${gameId}` };
  const mod = getMod(modId);
  if (!mod || !mod.enabled) return { ok: false, msg: 'Mod đã bị tắt' };
  if (!gm.enabled) return { ok: false, msg: 'Mod tạm đóng cho game này' };
  const required = gm.require_plan || mod.default_plan;
  if (!canUsePlan(row.plan, required))
    return { ok: false, msg: `Cần gói ${required}`, requiredPlan: required };
  if (q.isKilled.get(modId)) return { ok: false, msg: 'Mod bị tắt khẩn cấp' };
  if (gm.max_daily_uses > 0) {
    const day = new Date().toISOString().slice(0, 10);
    const u = q.getDailyUsage.get(row.key, modId, gameId, day);
    if (u && u.count >= gm.max_daily_uses)
      return { ok: false, msg: `Đã đạt giới hạn ${gm.max_daily_uses} lần/ngày`, dailyLimit: gm.max_daily_uses };
  }
  return { ok: true, gm, mod, requiredPlan: required };
}
function incModDaily(row, gameId, modId) {
  const gm = q.getGameMod.get(gameId, modId);
  if (!gm || gm.max_daily_uses === 0) return;
  const day = new Date().toISOString().slice(0, 10);
  q.incDailyUsage.run(row.key, modId, gameId, day);
}
// Validate config theo schema (chặn extra keys)
function validateModConfig(schema, cfg) {
  if (!schema || Object.keys(schema).length === 0) return { ok: true, data: cfg || {} };
  const extra = Object.keys(cfg || {}).filter(k => !(k in schema));
  if (extra.length) return { ok: false, msg: `Config có key lạ: ${extra.join(', ')}` };
  const out = {};
  for (const [k, rule] of Object.entries(schema)) {
    const v = cfg?.[k];
    if (v === undefined) { out[k] = rule.default; continue; }
    if (rule.type === 'number') {
      const n = Number(v);
      if (isNaN(n)) return { ok: false, msg: `${k} phải là số` };
      if (rule.min !== undefined && n < rule.min) return { ok: false, msg: `${k} >= ${rule.min}` };
      if (rule.max !== undefined && n > rule.max) return { ok: false, msg: `${k} <= ${rule.max}` };
      out[k] = n;
    } else if (rule.type === 'boolean') {
      out[k] = !!v;
    } else if (rule.type === 'string') {
      if (typeof v !== 'string') return { ok: false, msg: `${k} phải là string` };
      if (rule.enum && !rule.enum.includes(v)) return { ok: false, msg: `${k} ∈ ${rule.enum.join('|')}` };
      out[k] = v;
    }
  }
  return { ok: true, data: out };
}

/* =====================================================================
 * 8. MOD RATE LIMIT + KEY RATE LIMIT
 * ===================================================================== */
const MOD_RL_WINDOW_MS = 60 * 1000;
const MOD_RL_MAX = 120;
function checkModRateLimit(key, featureId) {
  const w = Math.floor(Date.now() / MOD_RL_WINDOW_MS);
  const r = q.rlGet.get(key, featureId, w);
  if (r && r.count >= MOD_RL_MAX) return false;
  q.rlUpsert.run(key, featureId, w);
  return true;
}
const KEY_RL_WINDOW = 60 * 1000;
const KEY_RL_MAX = 600;
function checkKeyRateLimit(key) {
  const w = Math.floor(Date.now() / KEY_RL_WINDOW);
  const row = db.prepare('SELECT count FROM key_rate_limits WHERE key = ? AND window_start = ?').get(key, w);
  if (row && row.count >= KEY_RL_MAX) return false;
  db.prepare(`INSERT INTO key_rate_limits (key, window_start, count) VALUES (?, ?, 1)
    ON CONFLICT(key, window_start) DO UPDATE SET count = count + 1`).run(key, w);
  return true;
}

/* =====================================================================
 * 9. PROXY MODULE
 * ===================================================================== */
let rrCounter = 0;
function pickProxy(plan, key, rotation) {
  const all = q.listEnabled.all().filter(p => canUsePlan(plan, p.require_plan));
  if (!all.length) return null;
  if (rotation === 'sticky' && key) {
    const s = q.getSticky.get(key);
    if (s && s.expires_at > Date.now()) {
      const found = all.find(p => p.id === s.proxy_id);
      if (found) return found;
    }
  }
  const pool = [];
  for (const p of all) for (let i = 0; i < p.weight; i++) pool.push(p);
  if (!pool.length) return all[0];
  const chosen = pool[rrCounter++ % pool.length];
  if (rotation === 'sticky' && key) q.setSticky.run(key, chosen.id, Date.now() + 10 * 60 * 1000);
  return chosen;
}
function checkProxyHealth(proxy) {
  return new Promise(resolve => {
    const start = Date.now();
    const target = proxy.protocol === 'https' ? 'https://api.ipify.org' : 'http://api.ipify.org';
    const url = new URL(target);
    let req;
    if (proxy.protocol === 'http' || proxy.protocol === 'https') {
      const mod = proxy.protocol === 'https' ? https : http;
      const headers = { Host: url.hostname };
      if (proxy.username) headers['Proxy-Authorization'] = 'Basic ' + Buffer.from(`${proxy.username}:${proxy.password || ''}`).toString('base64');
      req = mod.request({ host: proxy.host, port: proxy.port, method: 'GET', path: target, headers, timeout: 8000 });
    } else {
      req = net.connect({ host: proxy.host, port: proxy.port, timeout: 5000 });
    }
    const onOK = () => { const latency = Date.now() - start; q.setHealth.run('ok', Date.now(), latency, 1, 0, proxy.id); resolve({ ok: true, latency }); };
    const onFail = err => { q.setHealth.run('fail', Date.now(), null, 0, 1, proxy.id); resolve({ ok: false, err: err?.message || 'fail' }); };
    req.on('response', res => { res.resume(); onOK(); });
    req.on('connect', () => onOK());
    req.on('error', onFail);
    req.on('timeout', () => { req.destroy(); onFail(new Error('timeout')); });
    if (req.end) req.end();
  });
}
function forwardViaHttp(proxy, opts) {
  return new Promise((resolve, reject) => {
    const url = new URL(opts.url);
    const isHttps = url.protocol === 'https:';
    const targetMod = isHttps ? https : http;
    const proxyAuth = proxy.username ? 'Basic ' + Buffer.from(`${proxy.username}:${proxy.password || ''}`).toString('base64') : null;
    if (isHttps) {
      const connectReq = http.request({ host: proxy.host, port: proxy.port, method: 'CONNECT', path: `${url.hostname}:${url.port || 443}`, headers: proxyAuth ? { 'Proxy-Authorization': proxyAuth } : {}, timeout: opts.timeoutMs });
      connectReq.on('connect', (res, socket) => {
        if (res.statusCode !== 200) return reject(new Error(`CONNECT fail: ${res.statusCode}`));
        const req = targetMod.request(opts.url, { method: opts.method, headers: opts.headers || {}, timeout: opts.timeoutMs, socket, agent: false, servername: url.hostname }, r => {
          const chunks = []; r.on('data', c => chunks.push(c));
          r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: Buffer.concat(chunks) }));
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
        if (opts.body) req.write(opts.body);
        req.end();
      });
      connectReq.on('error', reject);
      connectReq.on('timeout', () => { connectReq.destroy(); reject(new Error('connect timeout')); });
      connectReq.end();
    } else {
      const headers = { ...(opts.headers || {}), Host: url.host };
      if (proxyAuth) headers['Proxy-Authorization'] = proxyAuth;
      const req = http.request({ host: proxy.host, port: proxy.port, method: opts.method, path: opts.url, headers, timeout: opts.timeoutMs }, r => {
        const chunks = []; r.on('data', c => chunks.push(c));
        r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: Buffer.concat(chunks) }));
      });
      req.on('error', reject);
      req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
      if (opts.body) req.write(opts.body);
      req.end();
    }
  });
}
function forwardViaSocks5(proxy, opts) {
  return new Promise((resolve, reject) => {
    const url = new URL(opts.url);
    const host = url.hostname;
    const port = Number(url.port) || (url.protocol === 'https:' ? 443 : 80);
    const socket = net.connect({ host: proxy.host, port: proxy.port, timeout: opts.timeoutMs });
    const fail = e => { try { socket.destroy(); } catch {} reject(e); };
    socket.on('error', fail);
    socket.on('timeout', () => fail(new Error('socks timeout')));
    let step = 'greet'; let buf = Buffer.alloc(0);
    socket.on('data', chunk => {
      buf = Buffer.concat([buf, chunk]);
      if (step === 'greet' && buf.length >= 2) {
        if (buf[1] !== 0x00) return fail(new Error('socks auth required'));
        buf = buf.slice(2);
        const hostBuf = Buffer.from(host, 'utf8');
        const portBuf = Buffer.alloc(2); portBuf.writeUInt16BE(port);
        socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));
        step = 'connect';
      }
      if (step === 'connect' && buf.length >= 10) {
        if (buf[1] !== 0x00) return fail(new Error('socks connect fail'));
        buf = buf.slice(10);
        step = 'tunnel';
        const isHttps = url.protocol === 'https:';
        let tlsSocket = socket;
        const doHttp = () => {
          const mod = isHttps ? https : http;
          const req = mod.request({ method: opts.method, path: url.pathname + url.search, headers: { ...(opts.headers || {}), Host: host }, socket: tlsSocket, agent: false, timeout: opts.timeoutMs }, r => {
            const chunks = []; r.on('data', c => chunks.push(c));
            r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: Buffer.concat(chunks) }));
          });
          req.on('error', fail);
          if (opts.body) req.write(opts.body);
          req.end();
        };
        if (isHttps) { tlsSocket = tls.connect({ socket, servername: host }, () => doHttp()); tlsSocket.on('error', fail); }
        else doHttp();
      }
    });
    socket.write(Buffer.from([0x05, 0x01, 0x00]));
  });
}
async function proxyFetch(proxy, opts) {
  if (proxy.protocol === 'socks5') return forwardViaSocks5(proxy, opts);
  return forwardViaHttp(proxy, opts);
}

/* =====================================================================
 * 10. APP + MIDDLEWARE
 * ===================================================================== */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', Number(process.env.TRUST_PROXY) || 0);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(compression());

// Static: chỉ serve public/
const PUBLIC_DIR = path.join(__dirname, 'public');
if (fs.existsSync(PUBLIC_DIR)) {
  app.use(express.static(PUBLIC_DIR, { dotfiles: 'deny', index: false, maxAge: '1h' }));
}

if (IS_PROD && !CORS_ORIGINS.length) fatal('Production bắt buộc CORS_ORIGINS');
const corsOptions = CORS_ORIGINS.length
  ? { origin: (o, cb) => (!o || CORS_ORIGINS.includes(o)) ? cb(null, true) : cb(new Error('CORS blocked')), credentials: true }
  : { origin: true, credentials: true };
app.use(cors(corsOptions));
app.use(express.json({ limit: '2mb' }));

app.use((req, res, next) => {
  const start = Date.now();
  metrics.requests++;
  res.on('finish', () => {
    if (res.statusCode >= 500) metrics.errors++;
    const dur = Date.now() - start;
    if (dur > 1000) { metrics.slow++; logWarn('slow request', { path: req.path, ms: dur }); }
  });
  next();
});

const limiter = (windowMs, max, msg) => rateLimit({ windowMs, max, standardHeaders: true, legacyHeaders: false, message: { ok: false, msg } });
app.use(limiter(60 * 1000, 300, 'Quá nhiều request'));
const keyLimiter   = limiter(60 * 1000, 100, 'Quá nhiều lần thử');
const adminLimiter = limiter(60 * 1000, 60, 'Quá nhiều request admin');
const proxyLimiter = limiter(60 * 1000, 60, 'Quá nhiều request proxy');

// Admin session (login bằng password, fallback master secret)
const adminSessions = new Map();
function requireAdmin(req, res, next) {
  const h = req.headers['authorization'] || '';
  const provided = h.startsWith('Bearer ') ? h.slice(7) : req.headers['x-admin-secret'];
  const sess = provided ? adminSessions.get(provided) : null;
  if (sess && sess.exp > Date.now()) { req.admin = { mode: 'session' }; return next(); }
  if (provided && safeEqual(provided, process.env.ADMIN_SECRET)) { req.admin = { mode: 'master' }; return next(); }
  auditLog('ADMIN_DENIED', { ip: req.ip, path: req.path });
  return res.status(403).json({ ok: false, msg: 'Không có quyền' });
}
function requireAuth(req, res, next) {
  const h = req.headers['authorization'] || '';
  if (!h.startsWith('Bearer ')) return res.status(401).json({ ok: false, msg: 'Thiếu token' });
  let payload;
  try { payload = jwt.verify(h.slice(7), process.env.TOKEN_SECRET, { algorithms: ['HS256'] }); }
  catch (e) { return res.status(401).json({ ok: false, msg: e.name === 'TokenExpiredError' ? 'Token đã hết hạn' : 'Token không hợp lệ' }); }
  if (payload.typ !== 'access') return res.status(401).json({ ok: false, msg: 'Sai loại token' });
  if (jtiCache.isRevoked(payload.jti)) return res.status(401).json({ ok: false, msg: 'Token đã bị thu hồi' });
  const r = lookupKey(payload.k);
  if (!r.row) return res.status(r.status || 404).json({ ok: false, msg: r.msg });
  const row = r.row;
  if (row.iccid && row.meid) {
    const deviceId = makeDeviceId(row.iccid, row.meid);
    if (payload.d !== 'UNBOUND_DEVICE' && deviceId !== payload.d) return res.status(401).json({ ok: false, msg: 'Thiết bị đã thay đổi' });
    req.deviceId = deviceId;
  } else req.deviceId = payload.d || 'UNBOUND_DEVICE';
  req.license = row;
  req.tokenPayload = payload;
  next();
}

/* =====================================================================
 * 11. ZOD SCHEMAS
 * ===================================================================== */
const keySchema   = z.string().trim().min(1).max(64).transform(s => s.toUpperCase());
const iccidSchema = z.string().transform(s => s.replace(/[\s-]/g, '')).refine(s => /^\d{18,22}$/.test(s), 'ICCID không hợp lệ');
const meidSchema  = z.string().transform(s => s.replace(/[\s:-]/g, '').toUpperCase())
                     .refine(s => /^[0-9A-F]{14}$/.test(s) || /^\d{18}$/.test(s), 'MEID không hợp lệ');
const nameSchema  = z.string().trim().max(50);
const planSchema  = z.enum(['FREE', 'PRO', 'VIP']);
const limitSchema = (def, max) => z.coerce.number().int().min(1).max(max).default(def);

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
  genKeys: z.object({ count: z.coerce.number().int().min(1).max(500).default(1), plan: planSchema.default('VIP'), durationDays: z.coerce.number().int().min(1).max(3650).default(30), hardLock: z.boolean().default(true), maxChanges: z.coerce.number().int().min(0).max(20).default(3), prefix: z.string().regex(/^[A-Z0-9]{2,10}$/).default('LIC') }),
  deleteKeys: z.object({ keys: z.array(keySchema).min(1).max(1000) }),
  restore: z.object({ backup: z.object({ tables: z.record(z.array(z.record(z.any()))) }) }),
  matchSave: z.object({ category: z.string().trim().min(1).max(50), result: z.enum(['win','lose','draw']), kills: z.coerce.number().int().min(0).max(10000).default(0), deaths: z.coerce.number().int().min(0).max(10000).default(0), assists: z.coerce.number().int().min(0).max(10000).default(0), duration: z.coerce.number().int().min(0).max(86400).default(0), sessionId: z.string().max(64).optional(), idempotencyKey: z.string().max(64).optional() }),
  history: z.object({ limit: limitSchema(50, 200) }),
  leaderboard: z.object({ category: z.string().max(50).optional(), metric: z.enum(['kills','deaths','wins','matches']).default('kills'), period: z.enum(['day','week','month','all']).default('all'), limit: limitSchema(20, 100) }),
  replaySave: z.object({ matchId: z.string().min(1).max(64), events: z.array(z.object({ t: z.number().int().nonnegative(), type: z.string().max(32), data: z.record(z.any()).optional() }).passthrough()).max(1000) }),
  replayGet: z.object({ replayId: z.string().max(64).optional(), matchId: z.string().max(64).optional() }).refine(v => v.replayId || v.matchId, 'Cần replayId hoặc matchId'),
  configSave: z.object({ config: z.record(z.any()) }),

  proxyAdd: z.object({ id: z.string().regex(/^[a-zA-Z0-9_-]{2,32}$/).optional(), protocol: z.enum(['http', 'https', 'socks5']), host: z.string().min(1).max(255), port: z.coerce.number().int().min(1).max(65535), username: z.string().max(128).optional(), password: z.string().max(128).optional(), label: z.string().max(64).optional(), weight: z.coerce.number().int().min(1).max(100).default(1), enabled: z.boolean().default(true), requirePlan: planSchema.default('PRO') }),
  proxyUpdate: z.object({ id: z.string().min(1).max(64), enabled: z.boolean().optional(), weight: z.coerce.number().int().min(1).max(100).optional(), requirePlan: planSchema.optional(), label: z.string().max(64).optional() }),
  proxyDelete: z.object({ id: z.string().min(1).max(64) }),
  proxyTest:   z.object({ id: z.string().min(1).max(64) }),
  proxyList:   z.object({ enabled: z.boolean().optional() }),
  proxyRequest: z.object({ key: keySchema, url: z.string().url(), method: z.enum(['GET','POST','PUT','DELETE','PATCH','HEAD','OPTIONS']).default('GET'), headers: z.record(z.string()).optional(), body: z.any().optional(), timeoutMs: z.coerce.number().int().min(1000).max(60000).default(15000), rotation: z.enum(['auto','sticky']).default('auto') }),
  proxyIpWhitelist: z.object({ key: keySchema, ips: z.array(z.string().max(64)).max(50) }),
  proxyStickyClear: z.object({ key: keySchema }),

  presetAdd: z.object({ name: z.string().min(1).max(64), description: z.string().max(255).optional(), game: z.string().min(1).max(32), mods: z.array(z.object({ id: z.string().max(32), enabled: z.boolean().default(true), config: z.record(z.any()).optional() })).min(1).max(50), requirePlan: planSchema.default('PRO') }),
  presetDelete: z.object({ id: z.string().min(1).max(64) }),
  presetApply:  z.object({ key: keySchema, presetId: z.string().min(1).max(64) }),

  annAdd: z.object({ title: z.string().min(1).max(128), body: z.string().min(1).max(2000), level: z.enum(['info','warn','critical']).default('info'), target: z.string().max(64).default('all'), startsAt: z.coerce.number().int().optional(), expiresAt: z.coerce.number().int().optional() }),
  annDelete: z.object({ id: z.string().min(1).max(64) }),

  injectV2: z.object({ key: keySchema, game: z.string().min(1).max(32), mods: z.array(z.string().max(32)).optional(), appVersion: z.string().max(32).optional(), deviceId: z.string().max(64).optional() }),
  injectRedeem: z.object({ sid: z.string().min(8).max(64), key: keySchema }),

  crash: z.object({ key: keySchema.optional(), appVersion: z.string().max(32).optional(), game: z.string().max(32).optional(), stack: z.string().min(1).max(20000), context: z.record(z.any()).optional() }),

  appVersionAdd: z.object({ platform: z.enum(['android','ios','pc']), version: z.string().min(1).max(32), downloadUrl: z.string().url(), notes: z.string().max(1000).optional(), forceUpdate: z.boolean().default(false), minSupported: z.string().max(32) }),
  appCheck: z.object({ platform: z.enum(['android','ios','pc']), currentVersion: z.string().max(32) }),

  killSwitch: z.object({ id: z.string().min(1).max(64), reason: z.string().min(1).max(255) }),
  killSwitchOff: z.object({ id: z.string().min(1).max(64) }),

  modEnableBulk: z.object({ key: keySchema, game: z.string().max(32).optional(), mods: z.array(z.object({ id: z.string().max(32), enabled: z.boolean(), config: z.record(z.any()).optional() })).min(1).max(50) }),

  // ===== CATALOG ADMIN =====
  gameUpsert: z.object({
    id: z.string().regex(/^[a-zA-Z0-9._-]{2,64}$/),
    name: z.string().min(1).max(128),
    packageName: z.string().max(128).optional(),
    version: z.string().max(32).default('1.0.0'),
    minAppVersion: z.string().max(32).default('1.0.0'),
    enabled: z.boolean().default(true),
    metadata: z.record(z.any()).optional()
  }),
  gameDelete: z.object({ id: z.string().min(1).max(64) }),
  modUpsert: z.object({
    id: z.string().regex(/^[a-zA-Z0-9._-]{2,32}$/),
    category: z.enum(['core','proxy','visual','combat','movement','security','cosmetic','misc']),
    description: z.string().min(1).max(255),
    defaultPlan: planSchema.default('FREE'),
    configSchema: z.record(z.any()).default({}),
    priceVnd: z.coerce.number().int().min(0).max(1e9).default(0),
    enabled: z.boolean().default(true)
  }),
  modDelete: z.object({ id: z.string().min(1).max(32) }),
  gameModUpsert: z.object({
    gameId: z.string().min(1).max(64),
    modId: z.string().min(1).max(32),
    enabled: z.boolean().default(true),
    requirePlan: planSchema.optional(),
    configOverride: z.record(z.any()).optional(),
    minAppVersion: z.string().max(32).optional(),
    maxDailyUses: z.coerce.number().int().min(0).max(100000).default(0),
    note: z.string().max(255).optional()
  }),
  gameModDelete: z.object({ gameId: z.string().min(1).max(64), modId: z.string().min(1).max(32) })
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
 * 12. AUTH / KEY / DEVICE ROUTES
 * ===================================================================== */
function handleKeyAuth(req, res) {
  const key = req.body.key || req.body.licenseKey || req.body.license_key || req.body.accessKey || req.body.keyCode;
  if (!key) return res.status(400).json({ ok: false, msg: 'Vui lòng gửi Key lên server' });
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  let row = r0.row;
  if (!row.used) {
    const expiresAt = new Date(Date.now() + row.duration_days * 86400000).toISOString();
    q.activate.run(expiresAt, row.key);
    addHistory(row.key, 'ACTIVATE', { expiresAt });
    row = q.getKey.get(row.key);
    bump('key_activated');
    fireWebhook('key.activated', { key: row.key, plan: row.plan, expiresAt });
  }
  if (isExpired(row)) return res.status(403).json({ ok: false, msg: 'Key đã hết hạn' });
  const t = issueTokens(row);
  res.json({
    ok: true, success: true, status: 'success', msg: 'OK',
    plan: row.plan, expire: new Date(row.expires_at).getTime(), expiresAt: new Date(row.expires_at).getTime(),
    isDeviceRegistered: !!(row.iccid && row.meid), deviceId: t.deviceId,
    deviceName: row.device_name || 'Thiết bị', hardLock: !!row.hard_lock,
    changeCount: row.change_count, maxChanges: row.max_changes, remainChanges: remainChanges(row),
    accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, jwt: t.accessToken
  });
}
['/api/check-key', '/api/login', '/api/auth', '/api/verify', '/api/check'].forEach(p => app.post(p, keyLimiter, handleKeyAuth));

app.post('/api/register-device', keyLimiter, validate(S.register), (req, res) => {
  const { key, iccid, meid, deviceName, hwid } = req.body;
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  if (!iccid || !meid) {
    const t = issueTokens(row);
    return res.json({ ok: true, msg: 'Đăng ký thành công', accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, deviceId: t.deviceId });
  }
  const deviceId = makeDeviceId(iccid, meid);
  if (row.iccid && row.meid) {
    if (row.iccid === iccid && row.meid === meid) {
      if (deviceName) q.rename.run(deviceName, row.key);
      const fresh = q.getKey.get(row.key);
      const t = issueTokens(fresh);
      return res.json({ ok: true, msg: 'Đã liên kết đúng', accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, deviceId, deviceName: fresh.device_name });
    }
    if (row.hard_lock) return res.status(423).json({ ok: false, msg: 'Key đã khóa cứng', hardLock: true });
    return res.status(403).json({ ok: false, msg: 'Key đã liên kết thiết bị khác' });
  }
  const at = new Date().toISOString();
  db.transaction(() => {
    q.bind.run({ key: row.key, iccid, meid, deviceName: deviceName || 'Device', hwid: hwid || getHWID(req), at, ver: DEVICE_ID_VERSION });
    addHistory(row.key, 'REGISTER', { deviceId, hardLock: !!row.hard_lock });
  })();
  const fresh = q.getKey.get(row.key);
  const t = issueTokens(fresh);
  fireWebhook('device.registered', { key: row.key, deviceId });
  res.json({ ok: true, msg: 'Đăng ký OK', accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, deviceId, deviceName: fresh.device_name, registeredAt: at, hardLock: !!fresh.hard_lock, changeCount: 0, maxChanges: fresh.max_changes });
});

app.post('/api/session', keyLimiter, validate(S.session), (req, res) => {
  const { key, iccid, meid } = req.body;
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  if (iccid && meid && row.iccid && row.meid && (row.iccid !== iccid || row.meid !== meid))
    return res.status(403).json({ ok: false, msg: 'Sai thiết bị' });
  const t = issueTokens(row);
  res.json({
    ok: true, accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, deviceId: t.deviceId,
    plan: row.plan, expire: new Date(row.expires_at).getTime(),
    hardLock: !!row.hard_lock, deviceName: row.device_name,
    changeCount: row.change_count, maxChanges: row.max_changes, remainChanges: remainChanges(row)
  });
});

app.post('/api/refresh', keyLimiter, validate(S.refresh), (req, res) => {
  let payload;
  try { payload = jwt.verify(req.body.refreshToken, process.env.TOKEN_SECRET, { algorithms: ['HS256'] }); }
  catch { return res.status(401).json({ ok: false, msg: 'Refresh token không hợp lệ' }); }
  if (payload.typ !== 'refresh') return res.status(401).json({ ok: false, msg: 'Sai loại token' });
  if (jtiCache.isRevoked(payload.jti)) return res.status(401).json({ ok: false, msg: 'Refresh token đã bị thu hồi' });
  const r0 = lookupKey(payload.k);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const t = issueTokens(r0.row);
  res.json({ ok: true, accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, expire: new Date(r0.row.expires_at).getTime() });
});

app.post('/api/logout', requireAuth, validate(S.refresh), (req, res) => {
  try {
    const p = jwt.verify(req.body.refreshToken, process.env.TOKEN_SECRET, { algorithms: ['HS256'] });
    if (p.k !== req.license.key) return res.status(403).json({ ok: false, msg: 'Không phải token của bạn' });
    jtiCache.revoke(p.jti, p.exp);
    jtiCache.revoke(req.tokenPayload.jti, req.tokenPayload.exp);
    auditLog('LOGOUT', { ip: req.ip, key: req.license.key });
    res.json({ ok: true, msg: 'Đã đăng xuất' });
  } catch { return res.status(400).json({ ok: false, msg: 'Token không hợp lệ' }); }
});

app.post('/api/revoke', requireAuth, validate(S.revoke), (req, res) => {
  try {
    const p = jwt.verify(req.body.token, process.env.TOKEN_SECRET, { algorithms: ['HS256'] });
    if (p.k !== req.license.key) return res.status(403).json({ ok: false, msg: 'Không phải token của bạn' });
    jtiCache.revoke(p.jti, p.exp);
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
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  if (!row.iccid) return res.status(400).json({ ok: false, msg: 'Chưa đăng ký thiết bị' });
  if (row.hard_lock) return res.status(423).json({ ok: false, msg: 'Key đã khóa cứng. Liên hệ admin.', hardLock: true });
  if (row.iccid === iccid && row.meid === meid) return res.json({ ok: true, msg: 'Trùng thiết bị hiện tại', deviceId: makeDeviceId(iccid, meid) });
  if (row.change_count >= row.max_changes) return res.status(429).json({ ok: false, msg: `Đã đổi tối đa (${row.max_changes} lần)`, changeCount: row.change_count, maxChanges: row.max_changes });
  if (q.findByDevice.get(iccid, meid, row.key)) return res.status(409).json({ ok: false, msg: 'Thiết bị đã liên kết với key khác' });
  const oldDeviceId = makeDeviceId(row.iccid, row.meid);
  db.transaction(() => {
    addHistory(row.key, 'CHANGE', { from: oldDeviceId, to: makeDeviceId(iccid, meid), reason: reason || '' });
    q.change.run({ key: row.key, iccid, meid, deviceName: deviceName || row.device_name || 'Device', ver: DEVICE_ID_VERSION });
  })();
  const fresh = q.getKey.get(row.key);
  const t = issueTokens(fresh);
  bump('device_changed');
  fireWebhook('device.changed', { key: row.key, from: oldDeviceId, to: makeDeviceId(iccid, meid) });
  res.json({ ok: true, msg: 'Đổi thiết bị OK', accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, oldDeviceId, newDeviceId: makeDeviceId(iccid, meid), changeCount: fresh.change_count, maxChanges: fresh.max_changes, remainChanges: remainChanges(fresh) });
});

/* =====================================================================
 * 13. FEATURES (auth) — dùng catalog engine
 * ===================================================================== */
const getFeatureRows = db.prepare('SELECT feature_id, enabled, config FROM features WHERE device_id = ?');
const upsertFeature = db.prepare(`INSERT INTO features (device_id, feature_id, enabled, config, updated_at)
  VALUES (@deviceId, @featureId, @enabled, @config, @now)
  ON CONFLICT(device_id, feature_id) DO UPDATE SET enabled = excluded.enabled,
    config = COALESCE(excluded.config, features.config), updated_at = excluded.updated_at`);
const upsertFeatureConfig = db.prepare(`INSERT INTO features (device_id, feature_id, enabled, config, updated_at)
  VALUES (@deviceId, @featureId, 0, @config, @now)
  ON CONFLICT(device_id, feature_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`);

app.get('/api/features', requireAuth, (req, res) => {
  const saved = Object.fromEntries(getFeatureRows.all(req.deviceId).map(r => [r.feature_id, r]));
  const allMods = q.listModsEnabled.all();
  const features = allMods.map(m => {
    const killed = !!q.isKilled.get(m.id);
    const gm = q.getGameMod.get('freefire', m.id); // default view dùng game freefire
    const required = gm?.require_plan || m.default_plan;
    return {
      id: m.id, description: m.description, requiredPlan: required, category: m.category,
      available: canUsePlan(req.license.plan, required),
      killed,
      enabled: !!saved[m.id]?.enabled && canUsePlan(req.license.plan, required) && !killed,
      config: saved[m.id]?.config ? JSON.parse(saved[m.id].config) : null,
      configSchema: JSON.parse(m.config_schema)
    };
  });
  res.json({ ok: true, plan: req.license.plan, features });
});

app.post('/api/features/toggle', requireAuth, validate(z.object({ featureId: z.string().max(32), enabled: z.boolean(), config: z.record(z.any()).optional(), game: z.string().max(64).optional() })), (req, res) => {
  const { featureId, enabled, config, game } = req.body;
  const mod = getMod(featureId);
  if (!mod) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại' });
  const gameId = game || 'freefire';
  const acc = checkModAccess(req.license, gameId, featureId);
  if (!acc.ok) return res.status(acc.requiredPlan ? 403 : 423).json({ ok: false, msg: acc.msg, requiredPlan: acc.requiredPlan });
  if (!checkModRateLimit(req.license.key, featureId)) return res.status(429).json({ ok: false, msg: 'Thao tác quá nhanh' });
  let cfg = null;
  if (config) {
    const v = validateModConfig(acc.gm.config_override ? deepMergeSchema(JSON.parse(mod.config_schema), JSON.parse(acc.gm.config_override)) : JSON.parse(mod.config_schema), config);
    if (!v.ok) return res.status(400).json({ ok: false, msg: v.msg });
    cfg = JSON.stringify(v.data);
  }
  upsertFeature.run({ deviceId: req.deviceId, featureId, enabled: enabled ? 1 : 0, config: cfg, now: Date.now() });
  q.logModUsage.run(req.license.key, req.deviceId, gameId, featureId, enabled ? 1 : 0, Date.now());
  res.json({ ok: true, featureId, enabled, game: gameId });
});

/* =====================================================================
 * 14. GAMES / MODS PUBLIC API (client dùng)
 * ===================================================================== */
app.get('/api/games', (req, res) => {
  const games = q.listGamesEnabled.all().map(g => {
    const mods = getEffectiveModsForGame(g.id);
    return {
      id: g.id, name: g.name, packageName: g.package_name,
      version: g.version, minAppVersion: g.min_app_version,
      metadata: g.metadata ? JSON.parse(g.metadata) : null,
      modCount: mods.length
    };
  });
  res.json({ ok: true, total: games.length, games });
});

app.post('/api/games/:gameId/mods', keyLimiter, (req, res) => {
  const gameId = req.params.gameId;
  const p = z.object({ key: keySchema }).safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const g = getGame(gameId);
  if (!g) return res.status(404).json({ ok: false, msg: 'Game không tồn tại' });
  if (!g.enabled) return res.status(403).json({ ok: false, msg: 'Game tạm đóng' });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;

  const saved = Object.fromEntries(getFeatureRows.all(row.iccid && row.meid ? makeDeviceId(row.iccid, row.meid) : 'UNBOUND_' + row.key).map(r => [r.feature_id, r]));
  const mods = getEffectiveModsForGame(gameId).map(m => {
    const killed = !!q.isKilled.get(m.id);
    return {
      id: m.id, description: m.description, category: m.category,
      requiredPlan: m.requiredPlan,
      available: canUsePlan(row.plan, m.requiredPlan),
      killed,
      enabled: !!saved[m.id]?.enabled && canUsePlan(row.plan, m.requiredPlan) && !killed,
      config: saved[m.id]?.config ? JSON.parse(saved[m.id].config) : null,
      configSchema: m.configSchema,
      priceVnd: m.priceVnd,
      maxDailyUses: m.maxDailyUses,
      note: m.note
    };
  });
  res.json({ ok: true, game: { id: g.id, name: g.name, version: g.version, minAppVersion: g.min_app_version }, plan: row.plan, mods });
});
/* =====================================================================
 * 15. COMPAT ROUTES (key-in-body)
 * ===================================================================== */
const compatKeySchema = z.object({
  key: keySchema, modId: z.string().max(32).optional(), enabled: z.boolean().optional(),
  config: z.record(z.any()).optional(), game: z.string().max(100).optional(),
  timestamp: z.number().optional(), hwid: z.string().max(128).optional(),
  iccid: iccidSchema.optional(), meid: meidSchema.optional(), deviceName: nameSchema.optional()
}).passthrough();

function resolveDeviceId(row) { return makeDeviceId(row.iccid, row.meid) || ('UNBOUND_' + row.key); }

app.post('/api/mod/toggle', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { key, modId, enabled, config, game } = p.data;
  if (!modId) return res.status(400).json({ ok: false, msg: 'Thiếu modId' });
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  if (!checkKeyRateLimit(row.key)) return res.status(429).json({ ok: false, msg: 'Key gọi quá nhanh' });
  const gameId = game || 'freefire';
  const acc = checkModAccess(row, gameId, modId);
  if (!acc.ok) return res.status(acc.requiredPlan ? 403 : 423).json({ ok: false, msg: acc.msg, requiredPlan: acc.requiredPlan });
  if (!checkModRateLimit(row.key, modId)) return res.status(429).json({ ok: false, msg: 'Thao tác quá nhanh' });

  let cfg = null;
  if (config) {
    const schema = acc.gm.config_override
      ? deepMergeSchema(JSON.parse(acc.mod.config_schema), JSON.parse(acc.gm.config_override))
      : JSON.parse(acc.mod.config_schema);
    const v = validateModConfig(schema, config);
    if (!v.ok) return res.status(400).json({ ok: false, msg: v.msg });
    cfg = JSON.stringify(v.data);
  }
  upsertFeature.run({ deviceId: resolveDeviceId(row), featureId: modId, enabled: enabled ? 1 : 0, config: cfg, now: Date.now() });
  q.logModUsage.run(row.key, resolveDeviceId(row), gameId, modId, enabled ? 1 : 0, Date.now());
  incModDaily(row, gameId, modId);
  auditLog('MOD_TOGGLE', { ip: req.ip, key: row.key, modId, gameId, enabled: !!enabled });
  res.json({ ok: true, modId, enabled: !!enabled, game: gameId });
});

app.post('/api/mod/config', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { key, modId, config, game } = p.data;
  if (!modId || !config) return res.status(400).json({ ok: false, msg: 'Thiếu modId/config' });
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  const gameId = game || 'freefire';
  const acc = checkModAccess(row, gameId, modId);
  if (!acc.ok) return res.status(acc.requiredPlan ? 403 : 423).json({ ok: false, msg: acc.msg, requiredPlan: acc.requiredPlan });
  const schema = acc.gm.config_override
    ? deepMergeSchema(JSON.parse(acc.mod.config_schema), JSON.parse(acc.gm.config_override))
    : JSON.parse(acc.mod.config_schema);
  const v = validateModConfig(schema, config);
  if (!v.ok) return res.status(400).json({ ok: false, msg: v.msg });
  upsertFeatureConfig.run({ deviceId: resolveDeviceId(row), featureId: modId, config: JSON.stringify(v.data), now: Date.now() });
  res.json({ ok: true, msg: 'Đã cập nhật config', modId, config: v.data });
});

app.post('/api/mod/status', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  const rows = getFeatureRows.all(resolveDeviceId(row));
  const state = {}, configs = {};
  rows.forEach(r => { state[r.feature_id] = !!r.enabled; if (r.config) configs[r.feature_id] = JSON.parse(r.config); });
  state.configs = configs;
  res.json({ ok: true, state });
});

app.post('/api/inject', proxyLimiter, validate(S.injectV2), (req, res) => {
  const { key, game, mods: requestedMods, appVersion } = req.body;
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  if (!checkKeyRateLimit(row.key)) return res.status(429).json({ ok: false, msg: 'Key gọi quá nhanh' });

  const g = getGame(game);
  if (!g) return res.status(400).json({ ok: false, msg: 'Game không hỗ trợ: ' + game });
  if (!g.enabled) return res.status(403).json({ ok: false, msg: 'Game tạm đóng' });
  if (appVersion && g.min_app_version && appVersion < g.min_app_version)
    return res.status(426).json({ ok: false, msg: `Cần app >= ${g.min_app_version}`, minAppVersion: g.min_app_version });

  const deviceIdResolved = resolveDeviceId(row);
  let mods;
  if (requestedMods && requestedMods.length) mods = requestedMods;
  else mods = getFeatureRows.all(deviceIdResolved).filter(r => r.enabled).map(r => r.feature_id);

  // Filter: chỉ giữ mod có trong game này, enabled, available
  const validMods = [];
  for (const m of mods) {
    const acc = checkModAccess(row, game, m);
    if (acc.ok) validMods.push(m);
  }
  if (!validMods.length) return res.status(400).json({ ok: false, msg: 'Không có mod nào hợp lệ cho game này' });

  const sid = 'SID-' + crypto.randomBytes(10).toString('hex').toUpperCase();
  const now = Date.now();
  const expiresAt = now + 60_000;
  const signature = signInjection(sid, deviceIdResolved, game, expiresAt);
  q.insertInject.run({ sid, key: row.key, deviceId: deviceIdResolved, game, mods: JSON.stringify(validMods), signature, ip: req.ip || null, expiresAt, createdAt: now });
  validMods.forEach(m => { q.logModUsage.run(row.key, deviceIdResolved, game, m, 1, now); incModDaily(row, game, m); });
  auditLog('INJECT_V2', { ip: req.ip, key: row.key, game, mods: validMods, sid });
  bump('inject_v2_total');
  res.json({
    ok: true, sid, mods: validMods, game, deviceId: deviceIdResolved,
    expiresAt, expiresIn: 60, signature, gameVersion: g.version,
    payloadBase64: Buffer.from(JSON.stringify({ sid, game, mods: validMods, deviceId: deviceIdResolved, issuedAt: now, expiresAt, signature, plan: row.plan })).toString('base64')
  });
});

app.post('/api/inject/redeem', keyLimiter, validate(S.injectRedeem), (req, res) => {
  const { sid, key } = req.body;
  const row = q.getInject.get(sid);
  if (!row) return res.status(404).json({ ok: false, msg: 'Session không tồn tại' });
  if (row.key !== key.toUpperCase()) return res.status(403).json({ ok: false, msg: 'Sai key' });
  if (row.used) return res.status(409).json({ ok: false, msg: 'Session đã dùng' });
  if (row.expires_at < Date.now()) return res.status(410).json({ ok: false, msg: 'Session hết hạn' });
  q.markInjectUsed.run(sid);
  res.json({ ok: true, msg: 'Đã kích hoạt', game: row.game, mods: JSON.parse(row.mods) });
});

app.post('/api/mod/bulk', proxyLimiter, validate(S.modEnableBulk), (req, res) => {
  const { key, mods, game } = req.body;
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  const gameId = game || 'freefire';
  const deviceId = resolveDeviceId(row);
  const applied = [], errors = [];
  db.transaction(() => {
    for (const m of mods) {
      const acc = checkModAccess(row, gameId, m.id);
      if (!acc.ok) { errors.push({ id: m.id, msg: acc.msg }); continue; }
      let cfg = null;
      if (m.config) {
        const schema = acc.gm.config_override
          ? deepMergeSchema(JSON.parse(acc.mod.config_schema), JSON.parse(acc.gm.config_override))
          : JSON.parse(acc.mod.config_schema);
        const v = validateModConfig(schema, m.config);
        if (!v.ok) { errors.push({ id: m.id, msg: v.msg }); continue; }
        cfg = JSON.stringify(v.data);
      }
      upsertFeature.run({ deviceId, featureId: m.id, enabled: m.enabled ? 1 : 0, config: cfg, now: Date.now() });
      q.logModUsage.run(row.key, deviceId, gameId, m.id, m.enabled ? 1 : 0, Date.now());
      incModDaily(row, gameId, m.id);
      applied.push({ id: m.id, enabled: m.enabled });
    }
  })();
  res.json({ ok: true, applied, errors, game: gameId });
});

app.post('/api/preset/apply', keyLimiter, validate(S.presetApply), (req, res) => {
  const { key, presetId } = req.body;
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  const preset = q.getPreset.get(presetId);
  if (!preset) return res.status(404).json({ ok: false, msg: 'Preset không tồn tại' });
  if (!canUsePlan(row.plan, preset.require_plan)) return res.status(403).json({ ok: false, msg: `Preset cần gói ${preset.require_plan}` });
  const mods = JSON.parse(preset.mods);
  const deviceId = resolveDeviceId(row);
  const applied = [], skipped = [];
  db.transaction(() => {
    for (const m of mods) {
      const acc = checkModAccess(row, preset.game, m.id);
      if (!acc.ok) { skipped.push(m.id); continue; }
      let cfg = null;
      if (m.config) {
        const schema = acc.gm.config_override
          ? deepMergeSchema(JSON.parse(acc.mod.config_schema), JSON.parse(acc.gm.config_override))
          : JSON.parse(acc.mod.config_schema);
        const v = validateModConfig(schema, m.config);
        cfg = v.ok ? JSON.stringify(v.data) : null;
      }
      upsertFeature.run({ deviceId, featureId: m.id, enabled: m.enabled ? 1 : 0, config: cfg, now: Date.now() });
      applied.push(m.id);
    }
  })();
  auditLog('PRESET_APPLY', { ip: req.ip, key: row.key, presetId, applied });
  res.json({ ok: true, preset: preset.name, applied, skipped });
});

/* =====================================================================
 * 16. MATCH / LEADERBOARD / REPLAY / CONFIG / ANNOUNCE / APP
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

app.post('/api/announcements', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  const now = Date.now();
  const rows = q.listAnnActive.all({ now });
  const filtered = rows.filter(a => {
    if (a.target === 'all') return true;
    if (a.target === 'plan:' + row.plan) return true;
    if (a.target.startsWith('game:') && p.data.game && p.data.game === a.target.slice(5)) return true;
    return false;
  });
  res.json({ ok: true, total: filtered.length, announcements: filtered.map(a => ({ id: a.id, title: a.title, body: a.body, level: a.level, createdAt: a.created_at })) });
});

app.post('/api/app/check', validate(S.appCheck), (req, res) => {
  const { platform, currentVersion } = req.body;
  const latest = q.getLatestVersion.get(platform);
  if (!latest) return res.json({ ok: true, updateRequired: false });
  const cmp = (a, b) => {
    const pa = a.split('.').map(Number), pb = b.split('.').map(Number);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const d = (pa[i] || 0) - (pb[i] || 0);
      if (d) return d;
    }
    return 0;
  };
  const outdated = cmp(currentVersion, latest.version) < 0;
  const tooOld = cmp(currentVersion, latest.min_supported) < 0;
  res.json({
    ok: true,
    latest: { version: latest.version, downloadUrl: latest.download_url, notes: latest.notes },
    updateRequired: outdated && (!!latest.force_update || tooOld),
    updateAvailable: outdated,
    forceUpdate: !!latest.force_update,
    minSupported: latest.min_supported
  });
});

app.post('/api/crash', keyLimiter, validate(S.crash), (req, res) => {
  const { key, appVersion, game, stack, context } = req.body;
  let deviceId = null;
  if (key) { const r = lookupKey(key); if (r.row) deviceId = resolveDeviceId(r.row); }
  const id = 'C-' + crypto.randomBytes(8).toString('hex');
  q.insertCrash.run({
    id, key: key || null, deviceId, appVersion: appVersion || null, game: game || null,
    stack, context: context ? JSON.stringify(context) : null, createdAt: Date.now()
  });
  auditLog('CRASH', { ip: req.ip, key: key || null, game: game || null });
  bump('crash_total');
  res.json({ ok: true, id });
});

app.get('/api/killswitch', (req, res) => {
  const rows = q.listKill.all();
  res.json({ ok: true, list: rows.map(r => ({ id: r.id, reason: r.reason, since: r.created_at })) });
});

app.post('/api/config/save', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  if (!p.data.config) return res.status(400).json({ ok: false, msg: 'Thiếu config' });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  db.prepare(`INSERT INTO configs (device_id, config, updated_at) VALUES (?, ?, ?)
    ON CONFLICT(device_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`)
    .run(resolveDeviceId(r0.row), JSON.stringify(p.data.config), Date.now());
  res.json({ ok: true, msg: 'Đã lưu config' });
});
app.post('/api/config/load', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const r = db.prepare('SELECT config, updated_at FROM configs WHERE device_id = ?').get(resolveDeviceId(r0.row));
  if (!r) return res.json({ ok: true, config: null });
  res.json({ ok: true, config: JSON.parse(r.config), updatedAt: r.updated_at });
});
app.post('/api/device-info', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  if (!row.iccid || !row.meid) return res.json({ ok: true, bound: false });
  res.json({
    ok: true, bound: true, deviceId: makeDeviceId(row.iccid, row.meid), deviceName: row.device_name,
    iccidMasked: maskId(row.iccid), meidMasked: maskId(row.meid),
    registeredAt: row.registered_at, plan: row.plan, hardLock: !!row.hard_lock,
    changeCount: row.change_count, maxChanges: row.max_changes, remainChanges: remainChanges(row),
    renewCount: row.renew_count, lastRenewAt: row.last_renew_at
  });
});
app.post('/api/refresh-key', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const t = issueTokens(r0.row);
  res.json({ ok: true, ...t, expire: new Date(r0.row.expires_at).getTime(), plan: r0.row.plan });
});

/* =====================================================================
 * 17. PROXY ROUTES
 * ===================================================================== */
function checkProxyWhitelist(row, req) {
  const list = q.whitelistByKey.all(row.key).map(r => r.ip);
  if (!list.length) return true;
  const ip = req.ip || '';
  return list.some(allowed => ip === allowed || ip.endsWith(allowed));
}
app.post('/api/proxy/request', proxyLimiter, validate(S.proxyRequest), async (req, res) => {
  const { key, url, method, headers, body, timeoutMs, rotation } = req.body;
  const r0 = lookupKey(key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  const acc = checkModAccess(row, 'proxy', 'proxy_http');
  // Proxy là mod đặc biệt, không gắn với game → dùng plan
  if (!canUsePlan(row.plan, 'PRO')) return res.status(403).json({ ok: false, msg: `Gói ${row.plan} không dùng proxy` });
  if (rotation === 'auto' && !canUsePlan(row.plan, 'VIP')) rotation = 'sticky';
  if (!checkProxyWhitelist(row, req)) return res.status(403).json({ ok: false, msg: 'IP không được phép dùng proxy' });
  const proxy = pickProxy(row.plan, row.key, rotation);
  if (!proxy) return res.status(503).json({ ok: false, msg: 'Không có proxy khả dụng cho gói của bạn' });
  const start = Date.now();
  try {
    const result = await proxyFetch(proxy, { url, method, headers: headers || {}, body: body ? JSON.stringify(body) : undefined, timeoutMs });
    const latency = Date.now() - start;
    q.logUsage.run(row.key, proxy.id, new URL(url).host, result.status, latency, Date.now());
    q.setHealth.run('ok', Date.now(), latency, 1, 0, proxy.id);
    bump('proxy_ok');
    auditLog('PROXY_OK', { ip: req.ip, key: row.key, proxyId: proxy.id, status: result.status });
    res.json({ ok: true, proxy: { id: proxy.id, protocol: proxy.protocol }, status: result.status, headers: result.headers, body: result.body.toString('base64'), encoding: 'base64', latencyMs: latency });
  } catch (e) {
    q.setHealth.run('fail', Date.now(), null, 0, 1, proxy.id);
    bump('proxy_fail');
    auditLog('PROXY_FAIL', { ip: req.ip, key: row.key, proxyId: proxy.id, err: e.message });
    res.status(502).json({ ok: false, msg: 'Proxy lỗi: ' + e.message, proxyId: proxy.id });
  }
});
app.post('/api/proxy/list-available', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  const all = q.listEnabled.all().filter(x => canUsePlan(row.plan, x.require_plan));
  res.json({ ok: true, plan: row.plan, total: all.length, proxies: all.map(x => ({ id: x.id, protocol: x.protocol, host: x.host, port: x.port, label: x.label, health: x.health, latencyMs: x.latency_ms, successCount: x.success_count, failCount: x.fail_count })) });
});
app.post('/api/proxy/my-ip', proxyLimiter, async (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const r0 = lookupKey(p.data.key);
  if (!r0.row) return res.status(r0.status || 404).json({ ok: false, msg: r0.msg });
  const row = r0.row;
  if (!checkProxyWhitelist(row, req)) return res.status(403).json({ ok: false, msg: 'IP không được phép' });
  const proxy = pickProxy(row.plan, row.key, 'auto');
  if (!proxy) return res.status(503).json({ ok: false, msg: 'Không có proxy' });
  try {
    const r = await proxyFetch(proxy, { url: 'https://api.ipify.org?format=json', method: 'GET', timeoutMs: 10000 });
    res.json({ ok: true, proxyId: proxy.id, ip: r.body.toString('utf8') });
  } catch (e) { res.status(502).json({ ok: false, msg: e.message }); }
});

/* =====================================================================
 * 18. ADMIN ROUTER
 * ===================================================================== */
const admin = express.Router();
admin.use(adminLimiter);

// Login (public trong router — không cần requireAdmin)
admin.post('/login', async (req, res) => {
  const { password } = req.body ?? {};
  if (!password || !ADMIN_PASSWORD_HASH) return res.status(400).json({ ok: false, msg: 'Thiếu thông tin hoặc chưa cấu hình password' });
  const ok = await bcrypt.compare(password, ADMIN_PASSWORD_HASH);
  if (!ok) { auditLog('ADMIN_LOGIN_FAIL', { ip: req.ip }); return res.status(401).json({ ok: false, msg: 'Sai mật khẩu' }); }
  const token = crypto.randomBytes(32).toString('hex');
  adminSessions.set(token, { exp: Date.now() + 8 * 3600 * 1000, ip: req.ip });
  auditLog('ADMIN_LOGIN_OK', { ip: req.ip });
  res.json({ ok: true, token, expiresIn: 8 * 3600 });
});
admin.post('/logout', requireAdmin, (req, res) => {
  const h = req.headers['authorization'] || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : req.headers['x-admin-secret'];
  if (t) adminSessions.delete(t);
  res.json({ ok: true });
});

admin.use(requireAdmin);

// ===== KEY MANAGEMENT =====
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
  fireWebhook('key.renewed', { key: row.key, addDays: req.body.addDays, newExpiresAt: newExp });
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
  res.json({ ok: true, total, keys: rows.map(k => ({ key: k.key, plan: k.plan, used: !!k.used, hardLock: !!k.hard_lock, bound: !!k.iccid, deviceName: k.device_name, deviceId: makeDeviceId(k.iccid, k.meid), expiresAt: k.expires_at, remainDays: k.expires_at ? Math.max(0, Math.ceil((new Date(k.expires_at).getTime() - Date.now()) / 86400000)) : null, changeCount: k.change_count, maxChanges: k.max_changes, registeredAt: k.registered_at, renewCount: k.renew_count, lastRenewAt: k.last_renew_at })) });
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

// ===== CATALOG: GAMES =====
admin.post('/games/list', (req, res) => {
  const rows = db.prepare('SELECT g.*, (SELECT COUNT(*) FROM game_mods gm WHERE gm.game_id = g.id AND gm.enabled = 1) AS mod_count FROM games g ORDER BY g.name').all();
  res.json({ ok: true, total: rows.length, games: rows.map(g => ({ id: g.id, name: g.name, packageName: g.package_name, version: g.version, minAppVersion: g.min_app_version, enabled: !!g.enabled, modCount: g.mod_count, metadata: g.metadata ? JSON.parse(g.metadata) : null, createdAt: g.created_at, updatedAt: g.updated_at })) });
});
admin.post('/games/upsert', validate(S.gameUpsert), (req, res) => {
  const b = req.body;
  q.upsertGame.run({ id: b.id, name: b.name, packageName: b.packageName || null, version: b.version, minAppVersion: b.minAppVersion, enabled: b.enabled ? 1 : 0, metadata: b.metadata ? JSON.stringify(b.metadata) : null, now: Date.now() });
  auditLog('GAME_UPSERT', { ip: req.ip, id: b.id });
  res.json({ ok: true, msg: 'Đã lưu game', id: b.id });
});
admin.post('/games/delete', validate(S.gameDelete), (req, res) => {
  const r = q.deleteGame.run(req.body.id);
  auditLog('GAME_DELETE', { ip: req.ip, id: req.body.id });
  res.json({ ok: true, removed: r.changes });
});
admin.post('/games/:id/mods', (req, res) => {
  const g = getGame(req.params.id);
  if (!g) return res.status(404).json({ ok: false, msg: 'Game không tồn tại' });
  const rows = db.prepare(`SELECT gm.*, m.category, m.description, m.default_plan, m.price_vnd, m.enabled AS mod_enabled
    FROM game_mods gm JOIN mods m ON m.id = gm.mod_id WHERE gm.game_id = ? ORDER BY m.id`).all(g.id);
  res.json({ ok: true, game: g.id, mods: rows.map(r => ({ modId: r.mod_id, enabled: !!r.enabled, modEnabled: !!r.mod_enabled, category: r.category, description: r.description, requirePlan: r.require_plan || r.default_plan, configOverride: r.config_override ? JSON.parse(r.config_override) : null, minAppVersion: r.min_app_version, maxDailyUses: r.max_daily_uses, note: r.note, priceVnd: r.price_vnd })) });
});

// ===== CATALOG: MODS =====
admin.post('/mods/list', (req, res) => {
  const rows = q.listMods.all();
  res.json({ ok: true, total: rows.length, mods: rows.map(m => ({ id: m.id, category: m.category, description: m.description, defaultPlan: m.default_plan, configSchema: JSON.parse(m.config_schema), priceVnd: m.price_vnd, enabled: !!m.enabled, createdAt: m.created_at, updatedAt: m.updated_at })) });
});
admin.post('/mods/upsert', validate(S.modUpsert), (req, res) => {
  const b = req.body;
  q.upsertMod.run({ id: b.id, category: b.category, description: b.description, defaultPlan: b.defaultPlan, schema: JSON.stringify(b.configSchema), price: b.priceVnd, enabled: b.enabled ? 1 : 0, now: Date.now() });
  auditLog('MOD_UPSERT', { ip: req.ip, id: b.id });
  res.json({ ok: true, msg: 'Đã lưu mod', id: b.id });
});
admin.post('/mods/delete', validate(S.modDelete), (req, res) => {
  const r = q.deleteMod.run(req.body.id);
  auditLog('MOD_DELETE', { ip: req.ip, id: req.body.id });
  res.json({ ok: true, removed: r.changes });
});

// ===== CATALOG: GAME_MOD OVERRIDES =====
admin.post('/game-mods/upsert', validate(S.gameModUpsert), (req, res) => {
  const b = req.body;
  if (!q.getGame.get(b.gameId)) return res.status(404).json({ ok: false, msg: 'Game không tồn tại' });
  if (!q.getMod.get(b.modId)) return res.status(404).json({ ok: false, msg: 'Mod không tồn tại' });
  q.upsertGameMod.run({
    gameId: b.gameId, modId: b.modId, enabled: b.enabled ? 1 : 0,
    requirePlan: b.requirePlan || null,
    configOverride: b.configOverride ? JSON.stringify(b.configOverride) : null,
    minAppVersion: b.minAppVersion || null,
    maxDaily: b.maxDailyUses,
    note: b.note || null,
    now: Date.now()
  });
  auditLog('GAME_MOD_UPSERT', { ip: req.ip, gameId: b.gameId, modId: b.modId });
  res.json({ ok: true, msg: 'Đã cập nhật override' });
});
admin.post('/game-mods/delete', validate(S.gameModDelete), (req, res) => {
  const r = q.deleteGameMod.run(req.body.gameId, req.body.modId);
  res.json({ ok: true, removed: r.changes });
});

// ===== FEATURES ADMIN =====
admin.post('/feature-set', validate(z.object({ deviceId: z.string().min(10).max(64), featureId: z.string().max(32), enabled: z.boolean(), config: z.record(z.any()).optional() })), (req, res) => {
  const { deviceId, featureId, enabled, config } = req.body;
  if (!getMod(featureId)) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại' });
  upsertFeature.run({ deviceId, featureId, enabled: enabled ? 1 : 0, config: config ? JSON.stringify(config) : null, now: Date.now() });
  auditLog('ADMIN_FEATURE_SET', { ip: req.ip, deviceId, featureId, enabled });
  res.json({ ok: true, msg: 'Đã cập nhật', deviceId, featureId, enabled });
});
admin.post('/feature-list', validate(z.object({ deviceId: z.string().min(10).max(64) })), (req, res) => {
  const rows = getFeatureRows.all(req.body.deviceId);
  res.json({ ok: true, features: rows.map(r => ({ featureId: r.feature_id, enabled: !!r.enabled, config: r.config ? JSON.parse(r.config) : null })) });
});

// ===== STATS =====
admin.post('/stats', (req, res) => {
  const now = new Date().toISOString();
  const one = (sql, ...p) => db.prepare(sql).get(...p).c;
  const byPlan = Object.fromEntries(db.prepare('SELECT plan, COUNT(*) c FROM keys GROUP BY plan').all().map(r => [r.plan, r.c]));
  const topCategories = db.prepare('SELECT category, COUNT(*) c FROM matches GROUP BY category ORDER BY c DESC LIMIT 10').all();
  const topMods = q.modUsageTop.all(Date.now() - 7 * 86400000);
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
    totalProxies: one('SELECT COUNT(*) c FROM proxies'),
    enabledProxies: one('SELECT COUNT(*) c FROM proxies WHERE enabled = 1'),
    totalInjections: one('SELECT COUNT(*) c FROM injections'),
    totalCrashes: one('SELECT COUNT(*) c FROM crash_reports'),
    activeKills: one('SELECT COUNT(*) c FROM kill_switch WHERE enabled = 1'),
    totalPresets: one('SELECT COUNT(*) c FROM presets'),
    totalGames: one('SELECT COUNT(*) c FROM games'),
    enabledGames: one('SELECT COUNT(*) c FROM games WHERE enabled = 1'),
    totalMods: one('SELECT COUNT(*) c FROM mods'),
    enabledMods: one('SELECT COUNT(*) c FROM mods WHERE enabled = 1'),
    totalGameMods: one('SELECT COUNT(*) c FROM game_mods WHERE enabled = 1'),
    topCategories, topMods,
    requests: metrics.requests, errors: metrics.errors, slow: metrics.slow,
    counters: metrics.counters
  });
});

// ===== BACKUP / RESTORE =====
const TABLE_COLUMNS = {
  keys: ['key','plan','duration_days','used','expires_at','iccid','meid','device_name','hwid','registered_at','device_id_version','change_count','max_changes','hard_lock','created_at','renew_count','last_renew_at'],
  key_history: ['id','key','action','data','at'],
  matches: ['id','device_id','device_name','plan','category','result','kills','deaths','assists','duration','session_id','timestamp','idempotency_key'],
  replays: ['id','match_id','device_id','events','timestamp'],
  configs: ['device_id','config','updated_at'],
  features: ['device_id','feature_id','enabled','config','updated_at'],
  proxies: ['id','protocol','host','port','username','password','label','weight','enabled','require_plan','health','last_check','latency_ms','success_count','fail_count','created_at'],
  proxy_whitelist: ['key','ip','created_at'],
  presets: ['id','name','description','game','mods','require_plan','created_at'],
  announcements: ['id','title','body','level','target','starts_at','expires_at','created_at'],
  app_versions: ['id','platform','version','download_url','notes','force_update','min_supported','created_at'],
  kill_switch: ['id','reason','enabled','created_at'],
  games: ['id','name','package_name','version','min_app_version','enabled','metadata','created_at','updated_at'],
  mods: ['id','category','description','default_plan','config_schema','price_vnd','enabled','created_at','updated_at'],
  game_mods: ['game_id','mod_id','enabled','require_plan','config_override','min_app_version','max_daily_uses','note','created_at','updated_at']
};
admin.post('/backup', (req, res) => {
  const tables = {};
  for (const t of Object.keys(TABLE_COLUMNS)) tables[t] = db.prepare(`SELECT * FROM ${t}`).all();
  auditLog('BACKUP', { ip: req.ip });
  res.json({ ok: true, backup: { version: VERSION, timestamp: new Date().toISOString(), tables } });
});
admin.post('/restore', express.json({ limit: '20mb' }), validate(S.restore), (req, res) => {
  const { tables } = req.body.backup;
  if (!Array.isArray(tables.keys)) return res.status(400).json({ ok: false, msg: 'Backup thiếu bảng keys' });
  try {
    db.transaction(() => {
      for (const [table, cols] of Object.entries(TABLE_COLUMNS)) {
        if (!tables[table]) continue;
        db.prepare(`DELETE FROM ${table}`).run();
        const ins = db.prepare(`INSERT INTO ${table} (${cols.join(',')}) VALUES (${cols.map(c => '@' + c).join(',')})`);
        for (const row of tables[table]) ins.run(Object.fromEntries(cols.map(c => [c, row[c] === undefined ? null : row[c]])));
      }
    })();
  } catch (e) { logErr('restore failed', { err: e.message }); return res.status(500).json({ ok: false, msg: 'Restore thất bại: ' + e.message }); }
  auditLog('RESTORE', { ip: req.ip });
  res.json({ ok: true, msg: 'Đã restore' });
});

// ===== PROXY ADMIN =====
admin.post('/proxy/add', validate(S.proxyAdd), (req, res) => {
  const b = req.body;
  const id = b.id || 'P-' + crypto.randomBytes(6).toString('hex');
  try { q.insertProxy.run({ id, protocol: b.protocol, host: b.host, port: b.port, username: b.username || null, password: b.password || null, label: b.label || null, weight: b.weight, enabled: b.enabled ? 1 : 0, requirePlan: b.requirePlan, createdAt: new Date().toISOString() }); }
  catch (e) { return res.status(409).json({ ok: false, msg: 'Không thêm được proxy: ' + e.message }); }
  auditLog('PROXY_ADD', { ip: req.ip, id, host: b.host, port: b.port, protocol: b.protocol });
  res.json({ ok: true, msg: 'Đã thêm proxy', id });
});
admin.post('/proxy/update', validate(S.proxyUpdate), (req, res) => {
  const b = req.body;
  const row = q.getProxy.get(b.id);
  if (!row) return res.status(404).json({ ok: false, msg: 'Proxy không tồn tại' });
  q.updateProxy.run({ id: b.id, enabled: b.enabled === undefined ? null : (b.enabled ? 1 : 0), weight: b.weight ?? null, requirePlan: b.requirePlan ?? null, label: b.label ?? null });
  if (b.enabled === false) db.prepare('DELETE FROM proxy_sticky WHERE proxy_id = ?').run(b.id);
  auditLog('PROXY_UPDATE', { ip: req.ip, id: b.id });
  res.json({ ok: true, msg: 'Đã cập nhật' });
});
admin.post('/proxy/delete', validate(S.proxyDelete), (req, res) => {
  const r = q.deleteProxy.run(req.body.id);
  db.prepare('DELETE FROM proxy_sticky WHERE proxy_id = ?').run(req.body.id);
  auditLog('PROXY_DELETE', { ip: req.ip, id: req.body.id });
  res.json({ ok: true, removed: r.changes });
});
admin.post('/proxy/list', validate(S.proxyList), (req, res) => {
  const rows = q.listProxies.all();
  const filtered = req.body.enabled === undefined ? rows : rows.filter(r => !!r.enabled === req.body.enabled);
  res.json({ ok: true, total: filtered.length, proxies: filtered.map(p => ({ id: p.id, protocol: p.protocol, host: p.host, port: p.port, label: p.label, weight: p.weight, enabled: !!p.enabled, requirePlan: p.require_plan, health: p.health, latencyMs: p.latency_ms, successCount: p.success_count, failCount: p.fail_count, lastCheck: p.last_check, hasAuth: !!(p.username), createdAt: p.created_at })) });
});
admin.post('/proxy/test', validate(S.proxyTest), async (req, res) => {
  const p = q.getProxy.get(req.body.id);
  if (!p) return res.status(404).json({ ok: false, msg: 'Proxy không tồn tại' });
  const result = await checkProxyHealth(p);
  res.json({ ok: result.ok, id: p.id, latencyMs: result.latency || null, err: result.err || null });
});
admin.post('/proxy/check-all', async (req, res) => {
  const all = q.listProxies.all();
  const results = [];
  for (const p of all) {
    const r = await checkProxyHealth(p);
    results.push({ id: p.id, ok: r.ok, latencyMs: r.latency || null, err: r.err || null });
  }
  auditLog('PROXY_CHECK_ALL', { ip: req.ip, count: results.length });
  res.json({ ok: true, total: results.length, results });
});
admin.post('/proxy/whitelist-set', validate(S.proxyIpWhitelist), (req, res) => {
  const { key, ips } = req.body;
  if (!q.getKey.get(key)) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  db.transaction(() => { q.clearWhitelist.run(key); const now = new Date().toISOString(); ips.forEach(ip => q.addWhitelist.run(key, ip, now)); })();
  auditLog('PROXY_WHITELIST', { ip: req.ip, key, ips });
  res.json({ ok: true, msg: `Đã set ${ips.length} IP` });
});
admin.post('/proxy/whitelist-get', validate(S.key), (req, res) => {
  const ips = q.whitelistByKey.all(req.body.key).map(r => r.ip);
  res.json({ ok: true, key: req.body.key, ips });
});
admin.post('/proxy/sticky-clear', validate(S.proxyStickyClear), (req, res) => {
  db.prepare('DELETE FROM proxy_sticky WHERE key = ?').run(req.body.key);
  res.json({ ok: true, msg: 'Đã xoá sticky' });
});
admin.post('/proxy/usage', validate(z.object({ key: keySchema, limit: limitSchema(100, 1000) })), (req, res) => {
  const rows = db.prepare('SELECT * FROM proxy_usage WHERE key = ? ORDER BY at DESC LIMIT ?').all(req.body.key, req.body.limit);
  res.json({ ok: true, total: rows.length, usage: rows });
});

// ===== PRESET ADMIN =====
admin.post('/preset/add', validate(S.presetAdd), (req, res) => {
  const b = req.body;
  const id = 'PR-' + crypto.randomBytes(6).toString('hex');
  try { q.insertPreset.run({ id, name: b.name, description: b.description || null, game: b.game, mods: JSON.stringify(b.mods), requirePlan: b.requirePlan, createdAt: new Date().toISOString() }); }
  catch (e) { return res.status(400).json({ ok: false, msg: e.message }); }
  res.json({ ok: true, msg: 'Đã tạo preset', id });
});
admin.post('/preset/list', (req, res) => {
  const rows = q.listPresets.all();
  res.json({ ok: true, total: rows.length, presets: rows.map(p => ({ id: p.id, name: p.name, description: p.description, game: p.game, mods: JSON.parse(p.mods), requirePlan: p.require_plan, createdAt: p.created_at })) });
});
admin.post('/preset/delete', validate(S.presetDelete), (req, res) => {
  const r = q.deletePreset.run(req.body.id);
  res.json({ ok: true, removed: r.changes });
});

// ===== ANNOUNCEMENT ADMIN =====
admin.post('/announcement/add', validate(S.annAdd), (req, res) => {
  const b = req.body;
  const id = 'A-' + crypto.randomBytes(6).toString('hex');
  const now = Date.now();
  q.insertAnn.run({ id, title: b.title, body: b.body, level: b.level, target: b.target, startsAt: b.startsAt ?? now, expiresAt: b.expiresAt ?? null, createdAt: now });
  auditLog('ANN_ADD', { ip: req.ip, id, level: b.level });
  res.json({ ok: true, msg: 'Đã tạo thông báo', id });
});
admin.post('/announcement/list', (req, res) => { res.json({ ok: true, announcements: q.listAnnAll.all() }); });
admin.post('/announcement/delete', validate(S.annDelete), (req, res) => {
  const r = q.deleteAnn.run(req.body.id);
  res.json({ ok: true, removed: r.changes });
});

// ===== APP VERSION + KILL + CRASH =====
admin.post('/app-version/add', validate(S.appVersionAdd), (req, res) => {
  const b = req.body;
  try { q.insertAppVersion.run({ platform: b.platform, version: b.version, downloadUrl: b.downloadUrl, notes: b.notes || null, forceUpdate: b.forceUpdate ? 1 : 0, minSupported: b.minSupported, createdAt: Date.now() }); }
  catch (e) { return res.status(409).json({ ok: false, msg: 'Version đã tồn tại hoặc lỗi: ' + e.message }); }
  auditLog('APP_VERSION_ADD', { ip: req.ip, platform: b.platform, version: b.version });
  res.json({ ok: true, msg: 'Đã thêm version' });
});
admin.post('/killswitch/on', validate(S.killSwitch), (req, res) => {
  q.insertKill.run({ id: req.body.id, reason: req.body.reason, createdAt: Date.now() });
  auditLog('KILL_ON', { ip: req.ip, id: req.body.id, reason: req.body.reason });
  fireWebhook('killswitch.on', { id: req.body.id, reason: req.body.reason });
  res.json({ ok: true, msg: `Đã tắt ${req.body.id}` });
});
admin.post('/killswitch/off', validate(S.killSwitchOff), (req, res) => {
  q.disableKill.run(req.body.id);
  auditLog('KILL_OFF', { ip: req.ip, id: req.body.id });
  res.json({ ok: true, msg: `Đã bật lại ${req.body.id}` });
});
admin.post('/killswitch/list', (req, res) => { res.json({ ok: true, list: q.listKill.all() }); });
admin.post('/crash/list', validate(z.object({ limit: limitSchema(100, 500) })), (req, res) => {
  const rows = q.listCrash.all(req.body.limit);
  res.json({ ok: true, total: rows.length, crashes: rows.map(c => ({ id: c.id, key: c.key, deviceId: c.device_id, appVersion: c.app_version, game: c.game, stack: c.stack, context: c.context ? JSON.parse(c.context) : null, createdAt: c.created_at })) });
});

app.use('/api/admin', admin);

/* =====================================================================
 * 19. METRICS + HEALTH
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
    '# HELP license_server_slow_requests_total Total slow requests (>1s)',
    '# TYPE license_server_slow_requests_total counter',
    `license_server_slow_requests_total ${metrics.slow}`,
    '# HELP license_server_keys_total Total keys',
    '# TYPE license_server_keys_total gauge',
    `license_server_keys_total ${db.prepare('SELECT COUNT(*) c FROM keys').get().c}`,
    '# HELP license_server_keys_active Active keys',
    '# TYPE license_server_keys_active gauge',
    `license_server_keys_active ${db.prepare('SELECT COUNT(*) c FROM keys WHERE expires_at > ?').get(now).c}`,
    '# HELP license_server_matches_total Total matches',
    '# TYPE license_server_matches_total counter',
    `license_server_matches_total ${db.prepare('SELECT COUNT(*) c FROM matches').get().c}`,
    '# HELP license_server_proxies_enabled Enabled proxies',
    '# TYPE license_server_proxies_enabled gauge',
    `license_server_proxies_enabled ${db.prepare('SELECT COUNT(*) c FROM proxies WHERE enabled = 1').get().c}`,
    '# HELP license_server_injections_total Total injections',
    '# TYPE license_server_injections_total counter',
    `license_server_injections_total ${db.prepare('SELECT COUNT(*) c FROM injections').get().c}`,
    '# HELP license_server_games_total Total games',
    '# TYPE license_server_games_total gauge',
    `license_server_games_total ${db.prepare('SELECT COUNT(*) c FROM games').get().c}`,
    '# HELP license_server_mods_total Total mods',
    '# TYPE license_server_mods_total gauge',
    `license_server_mods_total ${db.prepare('SELECT COUNT(*) c FROM mods').get().c}`
  ];
  for (const [k, v] of Object.entries(metrics.counters)) lines.push(`license_server_counter{name="${k}"} ${v}`);
  res.set('Content-Type', 'text/plain; version=0.0.4');
  res.send(lines.join('\n') + '\n');
});

app.get('/api/status', (req, res) => {
  res.json({
    online: true, version: VERSION, uptime: Math.floor(process.uptime()), serverTime: new Date().toISOString(),
    totalKeys: db.prepare('SELECT COUNT(*) c FROM keys').get().c,
    totalMatches: db.prepare('SELECT COUNT(*) c FROM matches').get().c,
    totalProxies: db.prepare('SELECT COUNT(*) c FROM proxies').get().c,
    totalGames: db.prepare('SELECT COUNT(*) c FROM games').get().c,
    totalMods: db.prepare('SELECT COUNT(*) c FROM mods').get().c,
    totalGameMods: db.prepare('SELECT COUNT(*) c FROM game_mods WHERE enabled = 1').get().c
  });
});

app.get('/healthz', (req, res) => {
  try { db.prepare('SELECT 1').get(); res.json({ ok: true, db: 'ok', uptime: process.uptime() }); }
  catch (e) { res.status(503).json({ ok: false, db: 'fail', err: e.message }); }
});

/* =====================================================================
 * 20. 404 + ERROR
 * ===================================================================== */
app.use((req, res) => res.status(404).json({ ok: false, msg: 'Không tìm thấy route' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ ok: false, msg: 'JSON không hợp lệ' });
  if (err.type === 'entity.too.large')   return res.status(413).json({ ok: false, msg: 'Body quá lớn' });
  logErr('unhandled', { path: req.path, err: err.message });
  res.status(500).json({ ok: false, msg: 'Lỗi máy chủ' });
});

/* =====================================================================
 * 21. CLEANUP + AUTO BACKUP
 * ===================================================================== */
const purge = () => {
  const cutoff30d = new Date(Date.now() - 30 * 86400000).toISOString();
  const r1 = db.prepare('DELETE FROM keys WHERE expires_at IS NOT NULL AND expires_at < ?').run(cutoff30d);
  const r2 = q.purgeRevoked.run(Math.floor(Date.now() / 1000) - 86400);
  const r3 = db.prepare('DELETE FROM proxy_usage WHERE at < ?').run(Date.now() - 7 * 86400000);
  const r4 = db.prepare('DELETE FROM proxy_sticky WHERE expires_at < ?').run(Date.now());
  const r5 = q.purgeInject.run(Date.now() - 10 * 60 * 1000);
  const r6 = q.rlPurge.run(Math.floor(Date.now() / 60000) - 10);
  const r7 = db.prepare('DELETE FROM key_rate_limits WHERE window_start < ?').run(Math.floor(Date.now() / 60000) - 10);
  const r8 = q.purgeDailyUsage.run(new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10));
  if (r1.changes) logInfo('cleanup keys', { count: r1.changes });
  if (r2.changes) logInfo('cleanup revoked', { count: r2.changes });
  if (r3.changes) logInfo('cleanup proxy_usage', { count: r3.changes });
  if (r4.changes) logInfo('cleanup sticky', { count: r4.changes });
  if (r5.changes) logInfo('cleanup injections', { count: r5.changes });
  if (r6.changes) logInfo('cleanup rate_limits', { count: r6.changes });
  if (r7.changes) logInfo('cleanup key_rate_limits', { count: r7.changes });
  if (r8.changes) logInfo('cleanup mod_daily_usage', { count: r8.changes });
};
function autoBackup() {
  try {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const file = path.join(BACKUP_DIR, `backup-${stamp}.db`);
    db.backup(file).then(() => {
      const files = fs.readdirSync(BACKUP_DIR).filter(f => f.startsWith('backup-')).sort();
      while (files.length > 7) fs.unlinkSync(path.join(BACKUP_DIR, files.shift()));
      logInfo('backup done', { file });
    }).catch(e => logErr('backup fail', { err: e.message }));
  } catch (e) { logErr('backup error', { err: e.message }); }
}

setInterval(purge, 6 * 60 * 60 * 1000).unref();
setInterval(autoBackup, 24 * 60 * 60 * 1000).unref();
setInterval(() => { try { db.pragma('wal_checkpoint(TRUNCATE)'); } catch (e) { logErr('wal checkpoint', { err: e.message }); } }, 60 * 60 * 1000).unref();
setInterval(() => {
  const all = q.listProxies.all().filter(p => p.enabled);
  all.forEach(p => checkProxyHealth(p).catch(() => {}));
}, 5 * 60 * 1000).unref();
setInterval(() => { const n = Date.now(); for (const [t, s] of adminSessions) if (s.exp <= n) adminSessions.delete(t); }, 60000).unref();

/* =====================================================================
 * 22. START
 * ===================================================================== */
let server;
if (TLS_CERT && TLS_KEY) {
  const creds = { key: fs.readFileSync(TLS_KEY), cert: fs.readFileSync(TLS_CERT) };
  server = https.createServer(creds, app);
  logInfo('HTTPS enabled');
} else {
  server = http.createServer(app);
  if (IS_PROD) logWarn('⚠️  Production chạy HTTP thô – hãy đặt sau Nginx/Caddy có TLS');
}

server.listen(PORT, '0.0.0.0', () => {
  const n = t => db.prepare(`SELECT COUNT(*) c FROM ${t}`).get().c;
  console.log('==================================================');
  console.log(`  🚀 License Server v${VERSION} (DB-DRIVEN CATALOG)`);
  console.log(`  📡 Port: ${PORT} | Env: ${NODE_ENV} | TLS: ${TLS_CERT ? 'yes' : 'no'}`);
  console.log(`  💾 DB: ${DB_PATH}`);
  console.log(`  🎮 Games: ${n('games')} | Mods: ${n('mods')} | Game-Mods: ${n('game_mods')}`);
  console.log(`  📊 Keys: ${n('keys')} | Matches: ${n('matches')} | Proxies: ${n('proxies')} | Injections: ${n('injections')}`);
  console.log('==================================================');
  console.log('👉 Đang chờ App kết nối...');
  console.log('🔑 Demo keys: DEMO-VIP-0001 | ASTRA-VIP-8888');
  if (!ADMIN_PASSWORD_HASH) console.log('⚠️  ADMIN_PASSWORD_HASH chưa set — /api/admin/login sẽ không hoạt động, dùng X-Admin-Secret');
});

function shutdown(signal) {
  logInfo('shutdown', { signal });
  try { auditStream.end(); } catch {}
  server.close(() => {
    try { db.pragma('wal_checkpoint(TRUNCATE)'); db.close(); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on('SIGINT',  () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('uncaughtException',  e => logErr('uncaught', { err: e.stack }));
process.on('unhandledRejection', e => logErr('unhandledRejection', { err: String(e) }));

module.exports = app;
