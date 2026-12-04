'use strict';
/* =====================================================================
 * License Server v6.0.0 — ASTRA GAME MOD EDITION (FULL UPGRADE)
 * =====================================================================
 * Nâng cấp so với v6.0.0:
 *  - Game offsets động + payload mod + feature requirements
 *  - Mod dependency/conflict, profile (stealth/balanced/rage)
 *  - Mod heartbeat + report + telemetry
 *  - Revenue, sessions, daily_stats, metrics dashboard
 *  - Mã hóa proxy credentials (AES-256-GCM)
 *  - Giới hạn response proxy, rate limit theo key
 *  - Bảo vệ /api/leaderboard
 *  - Sửa mapping game package name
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
const Database    = require('better-sqlite3');
const { z }       = require('zod');

/* =====================================================================
 * 0. CONFIG
 * ===================================================================== */
const VERSION  = '6.0.0';
const PORT     = Number(process.env.PORT) || 3000;
const NODE_ENV = process.env.NODE_ENV || 'development';

const ADMIN_SECRET  = process.env.ADMIN_SECRET;
const TOKEN_SECRET  = process.env.TOKEN_SECRET;
const ENCRYPT_KEY   = process.env.ENCRYPT_KEY || TOKEN_SECRET; // key mã hóa proxy creds
const ACCESS_TTL    = process.env.ACCESS_TTL  || '12h';
const REFRESH_TTL   = process.env.REFRESH_TTL || '30d';
const DB_PATH       = process.env.DB_PATH || path.join(__dirname, 'data.db');
const LOG_DIR       = process.env.LOG_DIR || path.dirname(DB_PATH);
const BACKUP_DIR    = process.env.BACKUP_DIR || path.join(LOG_DIR, 'backups');
const AUDIT_FILE    = path.join(LOG_DIR, 'audit.log');
const CORS_ORIGINS  = (process.env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
const PROXY_MAX_BYTES = Number(process.env.PROXY_MAX_BYTES) || 10 * 1024 * 1024; // 10MB

const WEAK_SECRETS = new Set([
  'MySuperSecretAdminKey2024',
  'MySuperSecretTokenKey2024ForJWTSigning'
]);
function fatal(msg) { console.error('FATAL:', msg); process.exit(1); }
if (NODE_ENV === 'production') {
  if (!ADMIN_SECRET) fatal('ADMIN_SECRET bắt buộc trong production');
  if (!TOKEN_SECRET) fatal('TOKEN_SECRET bắt buộc trong production');
}
if (!ADMIN_SECRET || WEAK_SECRETS.has(ADMIN_SECRET)) {
  if (NODE_ENV === 'production') fatal('ADMIN_SECRET yếu/không hợp lệ');
  process.env.ADMIN_SECRET = ADMIN_SECRET || crypto.randomBytes(32).toString('hex');
  console.warn('⚠️  ADMIN_SECRET mặc định bị cấm — đã tạo ngẫu nhiên (chỉ dùng dev)');
}
if (!TOKEN_SECRET || WEAK_SECRETS.has(TOKEN_SECRET)) {
  if (NODE_ENV === 'production') fatal('TOKEN_SECRET yếu/không hợp lệ');
  process.env.TOKEN_SECRET = TOKEN_SECRET || crypto.randomBytes(48).toString('hex');
  console.warn('⚠️  TOKEN_SECRET mặc định bị cấm — đã tạo ngẫu nhiên (chỉ dùng dev)');
}
if (process.env.ADMIN_SECRET.length < 16) fatal('ADMIN_SECRET phải >= 16 ký tự');
if (process.env.TOKEN_SECRET.length < 32) fatal('TOKEN_SECRET phải >= 32 ký tự');
if (!process.env.ENCRYPT_KEY || process.env.ENCRYPT_KEY.length < 32) fatal('ENCRYPT_KEY phải >= 32 ký tự');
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
-- ============ SCHEMA CŨ (giữ nguyên) ============
CREATE TABLE IF NOT EXISTS keys (
  key TEXT PRIMARY KEY, plan TEXT NOT NULL, duration_days INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0, expires_at TEXT, iccid TEXT, meid TEXT,
  device_name TEXT, hwid TEXT, registered_at TEXT,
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

-- ============ SCHEMA MỚI v7.0.0 ============
CREATE TABLE IF NOT EXISTS game_offsets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  game TEXT NOT NULL, game_version TEXT NOT NULL, offset_name TEXT NOT NULL,
  module TEXT NOT NULL DEFAULT 'libil2cpp.so', offset_value INTEGER,
  signature TEXT, description TEXT, required INTEGER NOT NULL DEFAULT 1,
  active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,
  UNIQUE(game, game_version, offset_name)
);
CREATE INDEX IF NOT EXISTS idx_offsets_game_ver ON game_offsets(game, game_version, active);

CREATE TABLE IF NOT EXISTS mod_payloads (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  mod_id TEXT NOT NULL, game TEXT NOT NULL, game_version TEXT NOT NULL,
  payload_type TEXT NOT NULL, payload_data TEXT NOT NULL,
  payload_hash TEXT NOT NULL, signature TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,
  UNIQUE(mod_id, game, game_version)
);
CREATE INDEX IF NOT EXISTS idx_payload_lookup ON mod_payloads(mod_id, game, game_version, active);

CREATE TABLE IF NOT EXISTS feature_requirements (
  mod_id TEXT NOT NULL, offset_name TEXT NOT NULL,
  required INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (mod_id, offset_name)
);

CREATE TABLE IF NOT EXISTS mod_heartbeat (
  key TEXT NOT NULL, sid TEXT NOT NULL, game TEXT, game_version TEXT,
  active_mods TEXT, fps INTEGER, memory_kb INTEGER, last_seen INTEGER NOT NULL,
  PRIMARY KEY (key, sid)
);
CREATE INDEX IF NOT EXISTS idx_hb_last_seen ON mod_heartbeat(last_seen);

CREATE TABLE IF NOT EXISTS mod_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key TEXT NOT NULL, mod_id TEXT NOT NULL, game TEXT, game_version TEXT,
  status TEXT NOT NULL, error_msg TEXT, at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mod_reports_lookup ON mod_reports(mod_id, status, at DESC);

CREATE TABLE IF NOT EXISTS revenue (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL,
  amount REAL NOT NULL, currency TEXT NOT NULL DEFAULT 'VND',
  plan TEXT, payment_method TEXT, transaction_id TEXT, note TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revenue_time ON revenue(created_at);
CREATE INDEX IF NOT EXISTS idx_revenue_key ON revenue(key);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, key TEXT NOT NULL, device_id TEXT, ip TEXT, user_agent TEXT,
  started_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, ended_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_key ON sessions(key, started_at DESC);

CREATE TABLE IF NOT EXISTS daily_stats (
  date TEXT PRIMARY KEY, active_keys INTEGER, new_keys INTEGER, expired_keys INTEGER,
  renewed_keys INTEGER, total_matches INTEGER, total_crashes INTEGER,
  total_injections INTEGER, total_revenue REAL, proxy_success_rate REAL,
  avg_latency_ms INTEGER, unique_devices INTEGER, updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS client_telemetry (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT, device_id TEXT,
  event TEXT NOT NULL, data TEXT, at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tel_event ON client_telemetry(event, at DESC);
CREATE INDEX IF NOT EXISTS idx_tel_key ON client_telemetry(key, at DESC);
`);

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

/* Seed offsets mẫu */
const seedOffset = db.prepare(`INSERT OR IGNORE INTO game_offsets (game, game_version, offset_name, offset_value, created_at) VALUES (?, ?, ?, ?, ?)`);
const nowMs = Date.now();
seedOffset.run('freefire', '1.100.0', 'player_pos',   0x1A2B3C0, nowMs);
seedOffset.run('freefire', '1.100.0', 'enemy_list',   0x1A2B400, nowMs);
seedOffset.run('freefire', '1.100.0', 'weapon_base',  0x1A2B500, nowMs);
seedOffset.run('freefire', '1.100.0', 'local_player', 0x1A2B600, nowMs);

/* Seed requirements mẫu */
const seedReq = db.prepare('INSERT OR IGNORE INTO feature_requirements (mod_id, offset_name, required) VALUES (?, ?, 1)');
['esp','aimbot','wallhack'].forEach(m => seedReq.run(m, 'enemy_list'));
seedReq.run('esp', 'local_player');
seedReq.run('aimbot', 'player_pos');
seedReq.run('speed', 'local_player');
seedReq.run('teleport', 'player_pos');
/* =====================================================================
 * 2.1 PREPARED STATEMENTS (cũ + mới)
 * ===================================================================== */
const q = {
  /* --- Keys (giữ nguyên) --- */
  getKey:       db.prepare('SELECT * FROM keys WHERE key = ?'),
  findByDevice: db.prepare('SELECT * FROM keys WHERE iccid = ? AND meid = ? AND key != ?'),
  activate:     db.prepare('UPDATE keys SET used = 1, expires_at = ? WHERE key = ? AND used = 0'),
  bind:         db.prepare(`UPDATE keys SET iccid = @iccid, meid = @meid, device_name = @deviceName, hwid = @hwid, registered_at = @at WHERE key = @key`),
  rename:       db.prepare('UPDATE keys SET device_name = ? WHERE key = ?'),
  change:       db.prepare(`UPDATE keys SET iccid = @iccid, meid = @meid, device_name = @deviceName, change_count = change_count + 1 WHERE key = @key`),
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

  /* --- Proxies (giữ nguyên - nhưng username/password sẽ được mã hóa khi ghi/đọc qua helper) --- */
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

  /* --- Presets / Ann / Inject / Crash / AppVersion / KillSwitch (giữ nguyên) --- */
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

  /* --- MỚI v7.0.0 --- */
  insertRevenue: db.prepare(`INSERT INTO revenue (key, amount, currency, plan, payment_method, transaction_id, note, created_at)
                             VALUES (@key, @amount, @currency, @plan, @paymentMethod, @transactionId, @note, @createdAt)`),
  listRevenue:   db.prepare('SELECT * FROM revenue ORDER BY created_at DESC LIMIT ?'),
  revenueSum:    db.prepare('SELECT COALESCE(SUM(amount),0) s FROM revenue WHERE created_at >= ?'),

  insertSession: db.prepare(`INSERT INTO sessions (id, key, device_id, ip, user_agent, started_at, last_seen, ended_at)
                             VALUES (@id, @key, @deviceId, @ip, @ua, @startedAt, @startedAt, NULL)`),
  touchSession:  db.prepare('UPDATE sessions SET last_seen = ? WHERE id = ?'),
  endSession:    db.prepare('UPDATE sessions SET ended_at = ? WHERE id = ? AND ended_at IS NULL'),

  insertTelemetry: db.prepare('INSERT INTO client_telemetry (key, device_id, event, data, at) VALUES (?, ?, ?, ?, ?)'),
  listTelemetry:   db.prepare('SELECT * FROM client_telemetry WHERE event = ? ORDER BY at DESC LIMIT ?'),

  upsertDaily: db.prepare(`INSERT INTO daily_stats (date, active_keys, new_keys, expired_keys, renewed_keys,
                            total_matches, total_crashes, total_injections, total_revenue,
                            proxy_success_rate, avg_latency_ms, unique_devices, updated_at)
    VALUES (@date, @activeKeys, @newKeys, @expiredKeys, @renewedKeys, @totalMatches, @totalCrashes,
            @totalInjections, @totalRevenue, @proxySuccessRate, @avgLatencyMs, @uniqueDevices, @updatedAt)
    ON CONFLICT(date) DO UPDATE SET
      active_keys = excluded.active_keys, new_keys = excluded.new_keys,
      expired_keys = excluded.expired_keys, renewed_keys = excluded.renewed_keys,
      total_matches = excluded.total_matches, total_crashes = excluded.total_crashes,
      total_injections = excluded.total_injections, total_revenue = excluded.total_revenue,
      proxy_success_rate = excluded.proxy_success_rate, avg_latency_ms = excluded.avg_latency_ms,
      unique_devices = excluded.unique_devices, updated_at = excluded.updated_at`),
  listDaily: db.prepare('SELECT * FROM daily_stats WHERE date >= ? ORDER BY date DESC'),

  insertHeartbeat: db.prepare(`INSERT INTO mod_heartbeat (key, sid, game, game_version, active_mods, fps, memory_kb, last_seen)
    VALUES (@key, @sid, @game, @gameVersion, @activeMods, @fps, @memoryKb, @lastSeen)
    ON CONFLICT(key, sid) DO UPDATE SET active_mods = excluded.active_mods,
      fps = excluded.fps, memory_kb = excluded.memory_kb, last_seen = excluded.last_seen`),
  liveHeartbeats: db.prepare('SELECT * FROM mod_heartbeat WHERE last_seen > ? ORDER BY last_seen DESC'),

  insertModReport: db.prepare(`INSERT INTO mod_reports (key, mod_id, game, game_version, status, error_msg, at)
                               VALUES (?, ?, ?, ?, ?, ?, ?)`),
  listModReports:  db.prepare('SELECT * FROM mod_reports WHERE mod_id = ? AND status = ? ORDER BY at DESC LIMIT ?'),

  insertPayload: db.prepare(`INSERT INTO mod_payloads (mod_id, game, game_version, payload_type, payload_data, payload_hash, signature, active, created_at)
    VALUES (@modId, @game, @gameVersion, @type, @data, @hash, @sig, 1, @createdAt)
    ON CONFLICT(mod_id, game, game_version) DO UPDATE SET
      payload_type = excluded.payload_type, payload_data = excluded.payload_data,
      payload_hash = excluded.payload_hash, signature = excluded.signature,
      active = 1, created_at = excluded.created_at`),
  getPayload:  db.prepare('SELECT * FROM mod_payloads WHERE mod_id = ? AND game = ? AND game_version = ? AND active = 1'),

  getOffsets:  db.prepare('SELECT * FROM game_offsets WHERE game = ? AND game_version = ? AND active = 1'),
  latestVer:   db.prepare('SELECT game_version FROM game_offsets WHERE game = ? AND active = 1 ORDER BY game_version DESC LIMIT 1'),
  upsertOffset: db.prepare(`INSERT INTO game_offsets (game, game_version, offset_name, offset_value, signature, module, description, required, active, created_at)
    VALUES (@game, @gameVersion, @offsetName, @offsetValue, @signature, @module, @description, 1, @active, @createdAt)
    ON CONFLICT(game, game_version, offset_name) DO UPDATE SET
      offset_value = excluded.offset_value, signature = excluded.signature,
      module = excluded.module, description = excluded.description, active = excluded.active`),
  listOffsets: db.prepare('SELECT * FROM game_offsets ORDER BY game, game_version DESC, offset_name'),

  getRequirements: db.prepare('SELECT offset_name, required FROM feature_requirements WHERE mod_id = ?'),
  addRequirement:  db.prepare('INSERT OR IGNORE INTO feature_requirements (mod_id, offset_name, required) VALUES (?, ?, ?)')
};

function addHistory(key, action, data) {
  q.addHistory.run(key, action, data ? JSON.stringify(data) : null, new Date().toISOString());
}

/* =====================================================================
 * 2.2 ENCRYPT HELPERS (AES-256-GCM cho proxy creds)
 * ===================================================================== */
const ENC_KEY_BUF = crypto.createHash('sha256').update(process.env.ENCRYPT_KEY).digest();
function encCred(plain) {
  if (plain == null) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY_BUF, iv);
  const enc = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return 'v1:' + Buffer.concat([iv, tag, enc]).toString('base64');
}
function decCred(stored) {
  if (!stored) return null;
  if (!stored.startsWith('v1:')) return stored; // backward compat
  try {
    const buf = Buffer.from(stored.slice(3), 'base64');
    const iv = buf.slice(0, 12), tag = buf.slice(12, 28), enc = buf.slice(28);
    const d = crypto.createDecipheriv('aes-256-gcm', ENC_KEY_BUF, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(enc), d.final()]).toString('utf8');
  } catch (e) { logErr('decCred fail', { err: e.message }); return null; }
}
/* Wrapper lấy proxy với creds đã giải mã */
function getProxyDecrypted(id) {
  const p = q.getProxy.get(id);
  if (!p) return null;
  return { ...p, username: decCred(p.username), password: decCred(p.password) };
}
function listProxiesDecrypted() {
  return q.listProxies.all().map(p => ({ ...p, username: decCred(p.username), password: decCred(p.password) }));
}
function listEnabledDecrypted() {
  return q.listEnabled.all().map(p => ({ ...p, username: decCred(p.username), password: decCred(p.password) }));
}

/* =====================================================================
 * 3. JTI CACHE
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

/* =====================================================================
 * 4. AUDIT STREAM
 * ===================================================================== */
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

/* =====================================================================
 * 5. UTIL + GAMES + FEATURES (MỞ RỘNG)
 * ===================================================================== */
const PLAN_RANK = { FREE: 0, PRO: 1, VIP: 2 };
global.PLAN_RANK = PLAN_RANK;

/* SỬA mapping game */
const GAMES = {
  freefire:               { name: 'Free Fire',            version: '1.100.0', minAppVersion: '1.0.0', enabled: true },
  'com.dts.freefireth':   { name: 'Free Fire MAX',        version: '2.100.0', minAppVersion: '1.0.0', enabled: true },
  'com.garena.game.kgvn': { name: 'Liên Quân Mobile',      version: '1.55.0',  minAppVersion: '1.0.0', enabled: true }, // SỬA: đây là LQMB, không phải FF
  pubgm:                  { name: 'PUBG Mobile',          version: '3.2.0',   minAppVersion: '1.0.0', enabled: true },
  'com.tencent.ig':       { name: 'PUBG Mobile (Tencent)',version: '3.2.0',   minAppVersion: '1.0.0', enabled: true },
  codm:                   { name: 'COD Mobile',           version: '1.0.45',  minAppVersion: '1.0.0', enabled: true },
  mlbb:                   { name: 'Mobile Legends',       version: '1.8.50',  minAppVersion: '1.0.0', enabled: true },
  'com.mobile.legends':   { name: 'MLBB (Moonton)',       version: '1.8.50',  minAppVersion: '1.0.0', enabled: true },
  lolm:                   { name: 'LoL: Wild Rift',       version: '5.0.0',   minAppVersion: '1.0.0', enabled: true }
};

/* FEATURES mở rộng (giữ id cũ + thêm metadata) */
const FEATURES = {
  basic:      { plan: 'FREE', description: 'Tính năng cơ bản',  category: 'core', games: [],
                riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['core'] },
  analytics:  { plan: 'PRO',  description: 'Thống kê nâng cao', category: 'core', games: [],
                riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['core'] },
  export:     { plan: 'PRO',  description: 'Xuất dữ liệu',      category: 'core', games: [],
                riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['core'] },
  priority:   { plan: 'VIP',  description: 'Hỗ trợ ưu tiên',    category: 'core', games: [],
                riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['core'] },
  advanced:   { plan: 'VIP',  description: 'Công cụ nâng cao',  category: 'core', games: [],
                riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['core'] },
  proxy_http:   { plan: 'PRO', description: 'Forward HTTP/HTTPS proxy', category: 'proxy', games: [],
                  riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['proxy'] },
  proxy_socks:  { plan: 'VIP', description: 'SOCKS5 relay',            category: 'proxy', games: [],
                  riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['proxy'] },
  proxy_rotate: { plan: 'VIP', description: 'Rotate upstream pool',    category: 'proxy', games: [],
                  riskLevel: 'low', detectable: false, requires: ['proxy_http'], conflicts: [], tags: ['proxy'] },

  speed: { plan: 'FREE', description: 'Speedhack', category: 'movement',
           games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm','mlbb','com.mobile.legends'],
           configSchema: { speed: { type: 'number', min: 1, max: 10, default: 2 } },
           riskLevel: 'medium', detectable: true, requires: ['local_player'], conflicts: [], tags: ['movement','pvp'] },
  wallhack: { plan: 'PRO', description: 'Wallhack / Xuyên tường', category: 'visual',
              games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
              configSchema: { color: { type: 'string', default: '#ff0000' }, opacity: { type: 'number', min: 0, max: 1, default: 0.7 } },
              riskLevel: 'high', detectable: true, requires: ['esp'], conflicts: [], tags: ['visual','pvp'] },
  aimbot: { plan: 'VIP', description: 'Aimbot tự động', category: 'combat',
            games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm','mlbb','com.mobile.legends'],
            configSchema: { fov: { type: 'number', min: 10, max: 360, default: 90 }, smooth: { type: 'number', min: 0, max: 1, default: 0.5 }, targetPart: { type: 'string', enum: ['head','body','auto'], default: 'head' } },
            riskLevel: 'high', detectable: true, requires: ['esp'], conflicts: ['silent_aim'], tags: ['combat','rage'] },
  silent_aim: { plan: 'VIP', description: 'Silent Aimbot', category: 'combat',
                games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig'],
                configSchema: { fov: { type: 'number', min: 10, max: 360, default: 60 } },
                riskLevel: 'extreme', detectable: false, requires: ['esp'], conflicts: ['aimbot'], tags: ['combat','stealth'] },
  triggerbot: { plan: 'PRO', description: 'Trigger Bot', category: 'combat',
                games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
                configSchema: { delay: { type: 'number', min: 0, max: 500, default: 50 } },
                riskLevel: 'medium', detectable: true, requires: ['esp'], conflicts: [], tags: ['combat'] },
  norecoil: { plan: 'PRO', description: 'No Recoil', category: 'combat',
              games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
              configSchema: { strength: { type: 'number', min: 0, max: 100, default: 100 } },
              riskLevel: 'medium', detectable: true, requires: [], conflicts: [], tags: ['combat'] },
  magicbullet: { plan: 'VIP', description: 'Magic Bullet', category: 'combat',
                 games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
                 configSchema: {}, riskLevel: 'extreme', detectable: true, requires: ['aimbot'], conflicts: [], tags: ['combat','rage'] },
  fly: { plan: 'VIP', description: 'Fly Hack', category: 'movement',
         games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
         configSchema: { height: { type: 'number', min: 1, max: 1000, default: 100 } },
         riskLevel: 'extreme', detectable: true, requires: ['local_player'], conflicts: [], tags: ['movement','rage'] },
  teleport: { plan: 'VIP', description: 'Teleport', category: 'movement',
              games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig'],
              configSchema: { distance: { type: 'number', min: 1, max: 500, default: 50 } },
              riskLevel: 'extreme', detectable: true, requires: ['local_player','player_pos'], conflicts: [], tags: ['movement','rage'] },
  antiban: { plan: 'PRO', description: 'Anti-Ban', category: 'security',
             games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm','mlbb','com.mobile.legends','lolm'],
             configSchema: { aggressive: { type: 'boolean', default: true } },
             riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['security'] },
  antiaim: { plan: 'VIP', description: 'Anti-Aimbot', category: 'security',
             games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig'],
             configSchema: { strength: { type: 'number', min: 1, max: 10, default: 5 } },
             riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['security','stealth'] },
  esp: { plan: 'PRO', description: 'ESP / Xuyên thấu', category: 'visual',
         games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm','mlbb','com.mobile.legends'],
         configSchema: { box: { type: 'boolean', default: true }, name: { type: 'boolean', default: true }, distance: { type: 'boolean', default: true } },
         riskLevel: 'high', detectable: true, requires: ['enemy_list'], conflicts: [], tags: ['visual','pvp'] },
  fastfire: { plan: 'PRO', description: 'Fast Fire Rate', category: 'combat',
              games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
              configSchema: { multiplier: { type: 'number', min: 1, max: 5, default: 2 } },
              riskLevel: 'medium', detectable: true, requires: [], conflicts: [], tags: ['combat'] },
  noreload: { plan: 'PRO', description: 'No Reload', category: 'combat',
              games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
              configSchema: {}, riskLevel: 'medium', detectable: true, requires: [], conflicts: [], tags: ['combat'] },
  infinite_ammo: { plan: 'VIP', description: 'Infinite Ammo', category: 'combat',
                   games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
                   configSchema: {}, riskLevel: 'extreme', detectable: true, requires: ['noreload'], conflicts: [], tags: ['combat','rage'] },
  zoom: { plan: 'FREE', description: 'Zoom Xa', category: 'visual',
          games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm','mlbb','com.mobile.legends','lolm'],
          configSchema: { level: { type: 'number', min: 1, max: 8, default: 3 } },
          riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['visual'] },
  radar: { plan: 'VIP', description: 'Radar Mini-map', category: 'visual',
           games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig','codm'],
           configSchema: { showEnemy: { type: 'boolean', default: true } },
           riskLevel: 'high', detectable: true, requires: ['enemy_list'], conflicts: [], tags: ['visual','pvp'] },
  loot_esp: { plan: 'PRO', description: 'Loot ESP', category: 'visual',
              games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig'],
              configSchema: { minRarity: { type: 'string', enum: ['common','rare','epic','legendary'], default: 'rare' } },
              riskLevel: 'medium', detectable: true, requires: ['esp'], conflicts: [], tags: ['visual'] },
  grenade_esp: { plan: 'PRO', description: 'Grenade ESP', category: 'visual',
                 games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig'],
                 configSchema: {}, riskLevel: 'medium', detectable: true, requires: ['esp'], conflicts: [], tags: ['visual'] },
  no_fog: { plan: 'FREE', description: 'No Fog', category: 'visual',
            games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig'],
            configSchema: {}, riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['visual'] },
  no_grass: { plan: 'FREE', description: 'No Grass', category: 'visual',
              games: ['freefire','com.dts.freefireth','pubgm','com.tencent.ig'],
              configSchema: {}, riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['visual'] },
  unlockall: { plan: 'VIP', description: 'Unlock All Skin', category: 'cosmetic',
               games: ['freefire','com.dts.freefireth','mlbb','com.mobile.legends','lolm'],
               configSchema: { allSkins: { type: 'boolean', default: true } },
               riskLevel: 'low', detectable: false, requires: [], conflicts: [], tags: ['cosmetic'] }
};
global.FEATURES = FEATURES;

const MOD_PROFILES = {
  stealth:  { name: 'Stealth',  description: 'An toàn, ít bị ban',  mods: ['esp','antiaim','antiban','zoom','no_fog','no_grass'] },
  balanced: { name: 'Balanced', description: 'Cân bằng',            mods: ['esp','aimbot','norecoil','speed','antiban','zoom','radar'] },
  rage:     { name: 'Rage',     description: 'Tối đa sức mạnh',    mods: ['esp','aimbot','silent_aim','magicbullet','fly','teleport','infinite_ammo','speed'] }
};
global.MOD_PROFILES = MOD_PROFILES;

const MODS_BY_GAME = {};
Object.entries(FEATURES).forEach(([id, f]) => {
  (f.games || []).forEach(g => { (MODS_BY_GAME[g] ||= []).push(id); });
});
global.MODS_BY_GAME = MODS_BY_GAME;

/* =====================================================================
 * 5.1 UTIL (giữ nguyên + mở rộng)
 * ===================================================================== */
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
const canUse = (plan, featureId) => (PLAN_RANK[plan] ?? 0) >= (PLAN_RANK[FEATURES[featureId]?.plan] ?? 0);
const resolveDeviceId = row => makeDeviceId(row.iccid, row.meid) || ('UNBOUND_' + row.key);

const metrics = { requests: 0, errors: 0, startAt: Date.now(), counters: {}, slow: 0 };
function bump(name) { metrics.counters[name] = (metrics.counters[name] || 0) + 1; }

/* =====================================================================
 * 5.2 MOD HELPERS (dependency / conflict / payload / offsets)
 * ===================================================================== */
function canEnableMod(modId, currentlyEnabled) {
  const mod = FEATURES[modId];
  if (!mod) return { ok: false, msg: `Mod ${modId} không tồn tại` };
  const missing = (mod.requires || []).filter(r => FEATURES[r] && !currentlyEnabled.includes(r));
  if (missing.length) return { ok: false, msg: `Cần bật trước: ${missing.join(', ')}`, missing };
  const conflicts = (mod.conflicts || []).filter(c => currentlyEnabled.includes(c));
  if (conflicts.length) return { ok: false, msg: `Xung đột với: ${conflicts.join(', ')}`, conflicts };
  return { ok: true };
}
function resolveDependencies(modId, set = new Set()) {
  if (set.has(modId)) return set;
  const mod = FEATURES[modId];
  if (!mod) return set;
  (mod.requires || []).forEach(r => { if (FEATURES[r]) { set.add(r); resolveDependencies(r, set); } });
  set.add(modId);
  return set;
}
function signPayload(modId, game, gameVersion, payloadHash) {
  return crypto.createHmac('sha256', process.env.TOKEN_SECRET).update(`${modId}|${game}|${gameVersion}|${payloadHash}`).digest('hex');
}
function getOffsetsForGame(game, gameVersion) {
  const exact = q.getOffsets.all(game, gameVersion);
  if (exact.length) return { version: gameVersion, offsets: exact, fallback: false };
  const latest = q.latestVer.get(game);
  if (!latest) return { version: null, offsets: [], fallback: false };
  return { version: latest.game_version, offsets: q.getOffsets.all(game, latest.game_version), fallback: true };
}
function validateModConfig(modId, cfg) {
  const schema = FEATURES[modId]?.configSchema;
  if (!schema) return { ok: true, data: cfg || {} };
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
    } else if (rule.type === 'boolean') out[k] = !!v;
    else if (rule.type === 'string') {
      if (typeof v !== 'string') return { ok: false, msg: `${k} phải là string` };
      if (rule.enum && !rule.enum.includes(v)) return { ok: false, msg: `${k} ∈ ${rule.enum.join('|')}` };
      out[k] = v;
    }
  }
  return { ok: true, data: out };
}
const MOD_RL_WINDOW_MS = 60 * 1000;
const MOD_RL_MAX = 120;
function checkModRateLimit(key, featureId) {
  const w = Math.floor(Date.now() / MOD_RL_WINDOW_MS);
  const r = q.rlGet.get(key, featureId, w);
  if (r && r.count >= MOD_RL_MAX) return false;
  q.rlUpsert.run(key, featureId, w);
  return true;
}
function isFeatureKilled(featureId) { return !!q.isKilled.get(featureId); }
function signInjection(sid, deviceId, game, expiresAt) {
  return crypto.createHmac('sha256', process.env.TOKEN_SECRET).update(`${sid}|${deviceId}|${game}|${expiresAt}`).digest('hex');
}

/* =====================================================================
 * 7. PROXY MODULE (đã mã hóa creds)
 * ===================================================================== */
let rrCounter = 0;
function pickProxy(plan, key, rotation) {
  const all = listEnabledDecrypted().filter(p => (PLAN_RANK[plan] ?? 0) >= (PLAN_RANK[p.require_plan] ?? 0));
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
    const collect = (r) => {
      const chunks = []; let size = 0;
      r.on('data', c => {
        size += c.length;
        if (size > PROXY_MAX_BYTES) { r.destroy(); return reject(new Error('Response quá lớn (>' + PROXY_MAX_BYTES + ')')); }
        chunks.push(c);
      });
      r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: Buffer.concat(chunks) }));
      r.on('error', reject);
    };
    if (isHttps) {
      const connectReq = http.request({ host: proxy.host, port: proxy.port, method: 'CONNECT', path: `${url.hostname}:${url.port || 443}`, headers: proxyAuth ? { 'Proxy-Authorization': proxyAuth } : {}, timeout: opts.timeoutMs });
      connectReq.on('connect', (res, socket) => {
        if (res.statusCode !== 200) return reject(new Error(`CONNECT fail: ${res.statusCode}`));
        const req = targetMod.request(opts.url, { method: opts.method, headers: opts.headers || {}, timeout: opts.timeoutMs, socket, agent: false, servername: url.hostname }, collect);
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
      const req = http.request({ host: proxy.host, port: proxy.port, method: opts.method, path: opts.url, headers, timeout: opts.timeoutMs }, collect);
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
    let step = 'greet';
    let buf = Buffer.alloc(0);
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
            const chunks = []; let size = 0;
            r.on('data', c => {
              size += c.length;
              if (size > PROXY_MAX_BYTES) { r.destroy(); return reject(new Error('Response quá lớn')); }
              chunks.push(c);
            });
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
 * 8. APP + MIDDLEWARE
 * ===================================================================== */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', Number(process.env.TRUST_PROXY) || 0);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(compression());
app.use(express.static(__dirname));

const corsOptions = CORS_ORIGINS.length
  ? { origin: (o, cb) => (!o || CORS_ORIGINS.includes(o)) ? cb(null, true) : cb(new Error('CORS blocked')), credentials: true }
  : { origin: '*', methods: ['GET','POST','OPTIONS'], allowedHeaders: ['Content-Type','Authorization','X-Admin-Secret','X-Device-Id','Idempotency-Key'] };
app.use(cors(corsOptions));
app.use(express.json({ limit: '2mb' }));

app.use((req, res, next) => {
  const start = Date.now(); metrics.requests++;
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

function requireAdmin(req, res, next) {
  const h = req.headers['authorization'] || '';
  const provided = h.startsWith('Bearer ') ? h.slice(7) : req.headers['x-admin-secret'];
  if (!provided || !safeEqual(provided, process.env.ADMIN_SECRET)) {
    auditLog('ADMIN_DENIED', { ip: req.ip, path: req.path });
    return res.status(403).json({ ok: false, msg: 'Không có quyền' });
  }
  next();
}
function requireAuth(req, res, next) {
  const h = req.headers['authorization'] || '';
  if (!h.startsWith('Bearer ')) return res.status(401).json({ ok: false, msg: 'Thiếu token' });
  let payload;
  try { payload = jwt.verify(h.slice(7), process.env.TOKEN_SECRET, { algorithms: ['HS256'] }); }
  catch (e) { return res.status(401).json({ ok: false, msg: e.name === 'TokenExpiredError' ? 'Token đã hết hạn' : 'Token không hợp lệ' }); }
  if (payload.typ !== 'access') return res.status(401).json({ ok: false, msg: 'Sai loại token' });
  if (jtiCache.isRevoked(payload.jti)) return res.status(401).json({ ok: false, msg: 'Token đã bị thu hồi' });
  const { row, status, msg } = lookupKey(payload.k);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (row.iccid && row.meid) {
    const deviceId = makeDeviceId(row.iccid, row.meid);
    if (payload.d !== 'UNBOUND_DEVICE' && deviceId !== payload.d) return res.status(401).json({ ok: false, msg: 'Thiết bị đã thay đổi' });
    req.deviceId = deviceId;
  } else req.deviceId = payload.d || 'UNBOUND_DEVICE';
  req.license = row;
  req.tokenPayload = payload;
  next();
}

/* Rate limit theo key (thay vì IP) - chống xoay IP */
const keyRateMap = new Map();
function keyRateLimit(max = 120, windowMs = 60000) {
  return (req, res, next) => {
    const k = req.body?.key || req.headers['x-license-key'];
    if (!k) return next();
    const w = Math.floor(Date.now() / windowMs);
    const ent = keyRateMap.get(k) || { w, c: 0 };
    if (ent.w !== w) { ent.w = w; ent.c = 0; }
    ent.c++;
    keyRateMap.set(k, ent);
    if (ent.c > max) return res.status(429).json({ ok: false, msg: 'Quá nhiều request cho key này' });
    next();
  };
}
setInterval(() => { const w = Math.floor(Date.now() / 60000); for (const [k, v] of keyRateMap) if (v.w < w - 2) keyRateMap.delete(k); }, 60000).unref();

/* =====================================================================
 * 6. SCHEMA (Zod) - giữ nguyên + mở rộng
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
  toggle: z.object({ featureId: z.string().max(32), enabled: z.boolean(), config: z.record(z.any()).optional() }),
  featureConfig: z.object({ featureId: z.string().max(32), config: z.record(z.any()) }),
  adminFeature: z.object({ deviceId: z.string().min(10).max(32), featureId: z.string().max(32), enabled: z.boolean(), config: z.record(z.any()).optional() }),
  matchSave: z.object({ category: z.string().trim().min(1).max(50), result: z.enum(['win','lose','draw']), kills: z.coerce.number().int().min(0).max(10000).default(0), deaths: z.coerce.number().int().min(0).max(10000).default(0), assists: z.coerce.number().int().min(0).max(10000).default(0), duration: z.coerce.number().int().min(0).max(86400).default(0), sessionId: z.string().max(64).optional(), idempotencyKey: z.string().max(64).optional() }),
  history: z.object({ limit: limitSchema(50, 200) }),
  leaderboard: z.object({ key: keySchema, category: z.string().max(50).optional(), metric: z.enum(['kills','deaths','wins','matches']).default('kills'), period: z.enum(['day','week','month','all']).default('all'), limit: limitSchema(20, 100) }),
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

  injectV2: z.object({ key: keySchema, game: z.string().min(1).max(32), mods: z.array(z.string().max(32)).optional(), appVersion: z.string().max(32).optional(), deviceId: z.string().max(64).optional(), supportedMods: z.array(z.string().max(32)).optional() }),
  injectRedeem: z.object({ sid: z.string().min(8).max(64), key: keySchema }),

  crash: z.object({ key: keySchema.optional(), appVersion: z.string().max(32).optional(), game: z.string().max(32).optional(), stack: z.string().min(1).max(20000), context: z.record(z.any()).optional() }),

  appVersionAdd: z.object({ platform: z.enum(['android','ios','pc']), version: z.string().min(1).max(32), downloadUrl: z.string().url(), notes: z.string().max(1000).optional(), forceUpdate: z.boolean().default(false), minSupported: z.string().max(32) }),
  appCheck: z.object({ platform: z.enum(['android','ios','pc']), currentVersion: z.string().max(32) }),

  killSwitch: z.object({ id: z.string().min(1).max(64), reason: z.string().min(1).max(255) }),
  killSwitchOff: z.object({ id: z.string().min(1).max(64) }),

  modConfigSet: z.object({ key: keySchema, game: z.string().max(32).optional(), modId: z.string().min(1).max(32), config: z.record(z.any()) }),
  modEnableBulk: z.object({ key: keySchema, game: z.string().max(32).optional(), mods: z.array(z.object({ id: z.string().max(32), enabled: z.boolean(), config: z.record(z.any()).optional() })).min(1).max(50) }),

  /* MỚI v7.0.0 */
  revenueAdd: z.object({ key: keySchema, amount: z.coerce.number().min(0), currency: z.string().max(8).default('VND'), plan: planSchema.optional(), paymentMethod: z.enum(['momo','vnpay','bank','manual','other']).default('manual'), transactionId: z.string().max(128).optional(), note: z.string().max(500).optional() }),
  telemetry: z.object({ key: keySchema.optional(), deviceId: z.string().max(64).optional(), event: z.string().min(1).max(64), data: z.record(z.any()).optional() }),
  offsetsSet: z.object({ game: z.string().min(1).max(32), gameVersion: z.string().min(1).max(32), offsetName: z.string().min(1).max(64), offsetValue: z.coerce.number().int().optional(), signature: z.string().max(256).optional(), module: z.string().max(64).default('libil2cpp.so'), description: z.string().max(255).optional(), active: z.boolean().default(true) }),
  payloadSet: z.object({ modId: z.string().max(32), game: z.string().max(32), gameVersion: z.string().max(32), type: z.enum(['lua_script','native_lib','config_only']), dataBase64: z.string().min(1).max(5 * 1024 * 1024) }),
  modReport: z.object({ key: keySchema, modId: z.string().max(32), game: z.string().max(32).optional(), gameVersion: z.string().max(32).optional(), status: z.enum(['ok','error']), errorMsg: z.string().max(2000).optional() }),
  heartbeat: z.object({ key: keySchema, sid: z.string().max(64), game: z.string().max(32).optional(), gameVersion: z.string().max(32).optional(), activeMods: z.array(z.string().max(32)).max(50).default([]), fps: z.coerce.number().int().min(0).max(1000).optional(), memoryKb: z.coerce.number().int().min(0).max(10000000).optional() }),
  toggleSmart: z.object({ key: keySchema, modId: z.string().max(32), enabled: z.boolean(), autoDeps: z.boolean().default(true) }),
  profileApply: z.object({ key: keySchema, profile: z.enum(['stealth','balanced','rage']) })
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
 * 9. AUTH / KEY ROUTES (giữ nguyên + hook session)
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
  const t = issueTokens(row);
  // Ghi session
  const sid = 'SE-' + crypto.randomBytes(8).toString('hex');
  q.insertSession.run({ id: sid, key: row.key, deviceId: t.deviceId, ip: req.ip || null, ua: req.headers['user-agent'] || null, startedAt: Date.now() });
  res.json({
    ok: true, success: true, status: 'success', msg: 'OK',
    plan: row.plan, expire: new Date(row.expires_at).getTime(), expiresAt: new Date(row.expires_at).getTime(),
    isDeviceRegistered: !!(row.iccid && row.meid), deviceId: t.deviceId,
    deviceName: row.device_name || 'Thiết bị', hardLock: !!row.hard_lock,
    changeCount: row.change_count, maxChanges: row.max_changes, remainChanges: remainChanges(row),
    accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, jwt: t.accessToken,
    sessionId: sid
  });
}
['/api/check-key', '/api/login', '/api/auth', '/api/verify', '/api/check'].forEach(p => app.post(p, keyLimiter, handleKeyAuth));

app.post('/api/register-device', keyLimiter, validate(S.register), (req, res) => {
  const { key, iccid, meid, deviceName, hwid } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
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
    q.bind.run({ key: row.key, iccid, meid, deviceName: deviceName || 'Device', hwid: hwid || getHWID(req), at });
    addHistory(row.key, 'REGISTER', { deviceId, hardLock: !!row.hard_lock });
  })();
  const fresh = q.getKey.get(row.key);
  const t = issueTokens(fresh);
  res.json({ ok: true, msg: 'Đăng ký OK', accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, deviceId, deviceName: fresh.device_name, registeredAt: at, hardLock: !!fresh.hard_lock, changeCount: 0, maxChanges: fresh.max_changes });
});

app.post('/api/session', keyLimiter, validate(S.session), (req, res) => {
  const { key, iccid, meid } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (iccid && meid && row.iccid && row.meid && (row.iccid !== iccid || row.meid !== meid))
    return res.status(403).json({ ok: false, msg: 'Sai thiết bị' });
  const t = issueTokens(row);
  res.json({ ok: true, accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, deviceId: t.deviceId, plan: row.plan, expire: new Date(row.expires_at).getTime(), hardLock: !!row.hard_lock, deviceName: row.device_name, changeCount: row.change_count, maxChanges: row.max_changes, remainChanges: remainChanges(row) });
});

app.post('/api/refresh', keyLimiter, validate(S.refresh), (req, res) => {
  let payload;
  try { payload = jwt.verify(req.body.refreshToken, process.env.TOKEN_SECRET, { algorithms: ['HS256'] }); }
  catch { return res.status(401).json({ ok: false, msg: 'Refresh token không hợp lệ' }); }
  if (payload.typ !== 'refresh') return res.status(401).json({ ok: false, msg: 'Sai loại token' });
  const { row, status, msg } = lookupKey(payload.k);
  if (!row) return res.status(status).json({ ok: false, msg });
  const t = issueTokens(row);
  res.json({ ok: true, accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, expire: new Date(row.expires_at).getTime() });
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
  res.json({ ok: true, bound: true, deviceId: req.deviceId, deviceName: r.device_name, iccidMasked: maskId(r.iccid), meidMasked: maskId(r.meid), registeredAt: r.registered_at, plan: r.plan, hardLock: !!r.hard_lock, changeCount: r.change_count, maxChanges: r.max_changes, remainChanges: remainChanges(r), renewCount: r.renew_count, lastRenewAt: r.last_renew_at });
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
  const t = issueTokens(fresh);
  bump('device_changed');
  res.json({ ok: true, msg: 'Đổi thiết bị OK', accessToken: t.accessToken, refreshToken: t.refreshToken, token: t.accessToken, oldDeviceId, newDeviceId: makeDeviceId(iccid, meid), changeCount: fresh.change_count, maxChanges: fresh.max_changes, remainChanges: remainChanges(fresh) });
});

/* =====================================================================
 * 10. FEATURE FLAGS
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
  const features = Object.entries(FEATURES).map(([id, f]) => ({
    id, description: f.description, requiredPlan: f.plan, category: f.category, games: f.games,
    riskLevel: f.riskLevel, detectable: f.detectable, requires: f.requires, conflicts: f.conflicts, tags: f.tags,
    available: canUse(req.license.plan, id),
    killed: isFeatureKilled(id),
    enabled: !!saved[id]?.enabled && canUse(req.license.plan, id) && !isFeatureKilled(id),
    config: saved[id]?.config ? JSON.parse(saved[id].config) : null,
    configSchema: f.configSchema || null
  }));
  res.json({ ok: true, plan: req.license.plan, features });
});

app.post('/api/features/toggle', requireAuth, validate(S.toggle), (req, res) => {
  const { featureId, enabled, config } = req.body;
  if (!FEATURES[featureId]) return res.status(400).json({ ok: false, msg: 'Tính năng không tồn tại' });
  if (!canUse(req.license.plan, featureId)) return res.status(403).json({ ok: false, msg: `Gói ${req.license.plan} cần nâng lên ${FEATURES[featureId].plan}` });
  if (isFeatureKilled(featureId)) return res.status(423).json({ ok: false, msg: 'Mod đã bị admin tắt khẩn cấp' });
  if (!checkModRateLimit(req.license.key, featureId)) return res.status(429).json({ ok: false, msg: 'Thao tác quá nhanh' });
  let cfg = null;
  if (config) {
    const v = validateModConfig(featureId, config);
    if (!v.ok) return res.status(400).json({ ok: false, msg: v.msg });
    cfg = JSON.stringify(v.data);
  }
  upsertFeature.run({ deviceId: req.deviceId, featureId, enabled: enabled ? 1 : 0, config: cfg, now: Date.now() });
  q.logModUsage.run(req.license.key, req.deviceId, null, featureId, enabled ? 1 : 0, Date.now());
  res.json({ ok: true, featureId, enabled });
});

app.post('/api/features/config', requireAuth, validate(S.featureConfig), (req, res) => {
  const { featureId, config } = req.body;
  if (!FEATURES[featureId]) return res.status(400).json({ ok: false, msg: 'Tính năng không tồn tại' });
  if (!canUse(req.license.plan, featureId)) return res.status(403).json({ ok: false, msg: `Gói ${req.license.plan} cần nâng lên ${FEATURES[featureId].plan}` });
  const v = validateModConfig(featureId, config);
  if (!v.ok) return res.status(400).json({ ok: false, msg: v.msg });
  upsertFeatureConfig.run({ deviceId: req.deviceId, featureId, config: JSON.stringify(v.data), now: Date.now() });
  res.json({ ok: true, msg: 'Đã cập nhật config', config: v.data });
});

/* =====================================================================
 * 11. MATCH & LEADERBOARD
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
  const match = { id: 'M-' + crypto.randomBytes(8).toString('hex'), deviceId: req.deviceId, deviceName: req.license.device_name, plan: req.license.plan, category: b.category, result: b.result, kills: b.kills, deaths: b.deaths, assists: b.assists, duration: b.duration, sessionId: b.sessionId || null, timestamp: Date.now(), idem };
  db.transaction(() => { insertMatch.run(match); trimMatches.run(req.deviceId, req.deviceId); })();
  bump('match_saved');
  res.json({ ok: true, msg: 'Đã lưu match', matchId: match.id });
});

app.post('/api/match/history', requireAuth, validate(S.history), (req, res) => {
  const rows = db.prepare('SELECT * FROM matches WHERE device_id = ? ORDER BY timestamp DESC LIMIT ?').all(req.deviceId, req.body.limit);
  res.json({ ok: true, total: rows.length, matches: rows });
});

/* SỬA: thêm auth bằng key cho leaderboard */
app.post('/api/leaderboard', keyLimiter, validate(S.leaderboard), (req, res) => {
  const { key, category, metric, period, limit } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const periods = { day: 86400000, week: 7 * 86400000, month: 30 * 86400000 };
  const cutoff = period === 'all' ? 0 : Date.now() - periods[period];
  const params = [cutoff];
  let where = 'timestamp >= ?';
  if (category) { where += ' AND category = ?'; params.push(category); }
  params.push(limit);
  const rows = db.prepare(`SELECT device_id, MAX(device_name) AS device_name, MAX(plan) AS plan,
      SUM(kills) AS kills, SUM(deaths) AS deaths, SUM(result = 'win') AS wins, COUNT(*) AS matches
    FROM matches WHERE ${where} GROUP BY device_id ORDER BY ${metric} DESC LIMIT ?`).all(...params);
  res.json({ ok: true, metric, period, total: rows.length,
    leaderboard: rows.map((d, i) => ({ rank: i + 1, player: d.device_name || 'Player', plan: d.plan, tag: d.device_id.slice(0, 6), kills: d.kills, deaths: d.deaths, wins: d.wins, matches: d.matches, kd: d.deaths > 0 ? +(d.kills / d.deaths).toFixed(2) : d.kills })) });
});

/* =====================================================================
 * 12. REPLAY
 * ===================================================================== */
app.post('/api/replay/save', requireAuth, validate(S.replaySave), (req, res) => {
  const { matchId, events } = req.body;
  const owns = db.prepare('SELECT 1 FROM matches WHERE id = ? AND device_id = ?').get(matchId, req.deviceId);
  if (!owns) return res.status(404).json({ ok: false, msg: 'Match không tồn tại' });
  const id = 'R-' + crypto.randomBytes(8).toString('hex');
  db.transaction(() => {
    db.prepare('INSERT INTO replays (id, match_id, device_id, events, timestamp) VALUES (?, ?, ?, ?, ?)').run(id, matchId, req.deviceId, JSON.stringify(events), Date.now());
    db.prepare(`DELETE FROM replays WHERE device_id = ? AND id NOT IN (SELECT id FROM replays WHERE device_id = ? ORDER BY timestamp DESC LIMIT 100)`).run(req.deviceId, req.deviceId);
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
 * 13. CONFIG SYNC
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
 * 14. COMPAT ROUTES (key-in-body)
 * ===================================================================== */
const compatKeySchema = z.object({
  key: keySchema, modId: z.string().max(32).optional(), enabled: z.boolean().optional(),
  config: z.record(z.any()).optional(), game: z.string().max(100).optional(),
  timestamp: z.number().optional(), hwid: z.string().max(128).optional(),
  iccid: iccidSchema.optional(), meid: meidSchema.optional(), deviceName: nameSchema.optional()
}).passthrough();

app.post('/api/mod/toggle', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { key, modId, enabled, config } = p.data;
  if (!modId) return res.status(400).json({ ok: false, msg: 'Thiếu modId' });
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!FEATURES[modId]) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại: ' + modId });
  if (!canUse(row.plan, modId)) return res.status(403).json({ ok: false, msg: `Gói ${row.plan} cần nâng lên ${FEATURES[modId].plan}` });
  if (isFeatureKilled(modId)) return res.status(423).json({ ok: false, msg: 'Mod đã bị tắt khẩn cấp' });
  if (!checkModRateLimit(row.key, modId)) return res.status(429).json({ ok: false, msg: 'Thao tác quá nhanh' });
  let cfg = null;
  if (config) {
    const v = validateModConfig(modId, config);
    if (!v.ok) return res.status(400).json({ ok: false, msg: v.msg });
    cfg = JSON.stringify(v.data);
  }
  upsertFeature.run({ deviceId: resolveDeviceId(row), featureId: modId, enabled: enabled ? 1 : 0, config: cfg, now: Date.now() });
  q.logModUsage.run(row.key, resolveDeviceId(row), null, modId, enabled ? 1 : 0, Date.now());
  auditLog('MOD_TOGGLE', { ip: req.ip, key: row.key, modId, enabled: !!enabled });
  res.json({ ok: true, modId, enabled: !!enabled });
});

app.post('/api/mod/config', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { key, modId, config } = p.data;
  if (!modId || !config) return res.status(400).json({ ok: false, msg: 'Thiếu modId/config' });
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!FEATURES[modId]) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại' });
  const v = validateModConfig(modId, config);
  if (!v.ok) return res.status(400).json({ ok: false, msg: v.msg });
  upsertFeatureConfig.run({ deviceId: resolveDeviceId(row), featureId: modId, config: JSON.stringify(v.data), now: Date.now() });
  res.json({ ok: true, msg: 'Đã cập nhật config', modId, config: v.data });
});

app.post('/api/mod/status', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const rows = getFeatureRows.all(resolveDeviceId(row));
  const state = {}, configs = {};
  rows.forEach(r => { state[r.feature_id] = !!r.enabled; if (r.config) configs[r.feature_id] = JSON.parse(r.config); });
  state.configs = configs;
  res.json({ ok: true, state });
});

/* =====================================================================
 * 15. INJECT V2 (kèm offsets + payload + config đầy đủ)
 * ===================================================================== */
app.post('/api/inject', proxyLimiter, keyRateLimit(), validate(S.injectV2), (req, res) => {
  const { key, game, mods: requestedMods, appVersion, supportedMods } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const g = GAMES[game];
  if (!g) return res.status(400).json({ ok: false, msg: 'Game không hỗ trợ: ' + game });
  if (!g.enabled) return res.status(403).json({ ok: false, msg: 'Game tạm đóng' });
  if (appVersion && g.minAppVersion && appVersion < g.minAppVersion)
    return res.status(426).json({ ok: false, msg: `Cần app >= ${g.minAppVersion}`, minAppVersion: g.minAppVersion });

  const deviceIdResolved = resolveDeviceId(row);
  let mods;
  if (requestedMods && requestedMods.length) mods = requestedMods;
  else mods = getFeatureRows.all(deviceIdResolved).filter(r => r.enabled).map(r => r.feature_id);

  mods = mods.filter(m => {
    const f = FEATURES[m];
    if (!f) return false;
    if ((f.games || []).length && !f.games.includes(game)) return false;
    if (isFeatureKilled(m)) return false;
    if (supportedMods && supportedMods.length && !supportedMods.includes(m)) return false; // client cũ không hỗ trợ mod mới
    return canUse(row.plan, m);
  });
  if (!mods.length) return res.status(400).json({ ok: false, msg: 'Không có mod nào hợp lệ cho game này' });

  /* Lấy config đầy đủ cho từng mod */
  const saved = Object.fromEntries(getFeatureRows.all(deviceIdResolved).map(r => [r.feature_id, r]));
  const modsWithConfig = mods.map(m => {
    const cfgRaw = saved[m]?.config ? JSON.parse(saved[m].config) : {};
    const v = validateModConfig(m, cfgRaw);
    return { id: m, config: v.ok ? v.data : {}, requirements: q.getRequirements.all(m).map(r => r.offset_name) };
  });

  /* Lấy offsets */
  const offsets = getOffsetsForGame(game, g.version);

  const sid = 'SID-' + crypto.randomBytes(10).toString('hex').toUpperCase();
  const now = Date.now();
  const expiresAt = now + 60_000;
  const signature = signInjection(sid, deviceIdResolved, game, expiresAt);
  q.insertInject.run({ sid, key: row.key, deviceId: deviceIdResolved, game, mods: JSON.stringify(mods), signature, ip: req.ip || null, expiresAt, createdAt: now });
  mods.forEach(m => q.logModUsage.run(row.key, deviceIdResolved, game, m, 1, now));
  auditLog('INJECT_V2', { ip: req.ip, key: row.key, game, mods, sid });
  bump('inject_v2_total');
  res.json({
    ok: true, sid, mods, modsWithConfig, game, deviceId: deviceIdResolved,
    expiresAt, expiresIn: 60, signature, gameVersion: g.version,
    offsets: offsets.offsets.map(o => ({ name: o.offset_name, value: o.offset_value, module: o.module, signature: o.signature })),
    offsetsFallback: offsets.fallback, offsetsVersion: offsets.version,
    payloadBase64: Buffer.from(JSON.stringify({ sid, game, mods: modsWithConfig, deviceId: deviceIdResolved, issuedAt: now, expiresAt, signature, plan: row.plan, offsets: offsets.offsets })).toString('base64')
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

app.get('/api/games', (req, res) => {
  res.json({ ok: true, games: Object.entries(GAMES).map(([id, g]) => ({ id, name: g.name, version: g.version, enabled: g.enabled, minAppVersion: g.minAppVersion, modCount: (MODS_BY_GAME[id] || []).length })) });
});

app.post('/api/games/:gameId/mods', (req, res) => {
  const gameId = req.params.gameId;
  const p = z.object({ key: keySchema }).safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const g = GAMES[gameId];
  if (!g) return res.status(404).json({ ok: false, msg: 'Game không tồn tại' });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const saved = Object.fromEntries(getFeatureRows.all(resolveDeviceId(row)).map(r => [r.feature_id, r]));
  const mods = (MODS_BY_GAME[gameId] || []).map(id => {
    const f = FEATURES[id];
    return { id, description: f.description, category: f.category, requiredPlan: f.plan, riskLevel: f.riskLevel, detectable: f.detectable, requires: f.requires, conflicts: f.conflicts, available: canUse(row.plan, id), killed: isFeatureKilled(id), enabled: !!saved[id]?.enabled && canUse(row.plan, id) && !isFeatureKilled(id), config: saved[id]?.config ? JSON.parse(saved[id].config) : null, configSchema: f.configSchema || null };
  });
  res.json({ ok: true, game: { id: gameId, name: g.name, version: g.version, enabled: g.enabled }, plan: row.plan, mods });
});

app.post('/api/mod/bulk', proxyLimiter, validate(S.modEnableBulk), (req, res) => {
  const { key, mods } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const deviceId = resolveDeviceId(row);
  const applied = [], errors = [];
  db.transaction(() => {
    for (const m of mods) {
      if (!FEATURES[m.id]) { errors.push({ id: m.id, msg: 'không tồn tại' }); continue; }
      if (!canUse(row.plan, m.id)) { errors.push({ id: m.id, msg: `cần ${FEATURES[m.id].plan}` }); continue; }
      if (isFeatureKilled(m.id)) { errors.push({ id: m.id, msg: 'bị tắt khẩn cấp' }); continue; }
      let cfg = null;
      if (m.config) {
        const v = validateModConfig(m.id, m.config);
        if (!v.ok) { errors.push({ id: m.id, msg: v.msg }); continue; }
        cfg = JSON.stringify(v.data);
      }
      upsertFeature.run({ deviceId, featureId: m.id, enabled: m.enabled ? 1 : 0, config: cfg, now: Date.now() });
      q.logModUsage.run(row.key, deviceId, null, m.id, m.enabled ? 1 : 0, Date.now());
      applied.push({ id: m.id, enabled: m.enabled });
    }
  })();
  res.json({ ok: true, applied, errors });
});

/* =====================================================================
 * 15.1 MOD ROUTES MỚI v7.0.0
 * ===================================================================== */

/* Toggle có kiểm tra dependency/conflict + auto bật mod phụ thuộc */
app.post('/api/mod/toggle-smart', keyLimiter, keyRateLimit(), validate(S.toggleSmart), (req, res) => {
  const { key, modId, enabled, autoDeps } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!FEATURES[modId]) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại' });
  if (!canUse(row.plan, modId)) return res.status(403).json({ ok: false, msg: `Cần gói ${FEATURES[modId].plan}` });
  if (isFeatureKilled(modId)) return res.status(423).json({ ok: false, msg: 'Mod bị tắt khẩn cấp' });

  const deviceId = resolveDeviceId(row);
  const current = getFeatureRows.all(deviceId).filter(r => r.enabled).map(r => r.feature_id);

  if (enabled) {
    const check = canEnableMod(modId, current);
    if (!check.ok) return res.status(409).json({ ok: false, msg: check.msg, missing: check.missing, conflicts: check.conflicts });
  }

  const toEnable = enabled && autoDeps ? Array.from(resolveDependencies(modId)) : [modId];
  const applied = [];
  db.transaction(() => {
    for (const m of toEnable) {
      if (!FEATURES[m]) continue;
      if (!canUse(row.plan, m)) continue;
      upsertFeature.run({ deviceId, featureId: m, enabled: enabled ? 1 : 0, config: null, now: Date.now() });
      q.logModUsage.run(row.key, deviceId, null, m, enabled ? 1 : 0, Date.now());
      applied.push(m);
    }
  })();
  res.json({ ok: true, modId, enabled, applied });
});

/* Áp profile */
app.post('/api/mod/profile', keyLimiter, validate(S.profileApply), (req, res) => {
  const { key, profile } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const prof = MOD_PROFILES[profile];
  if (!prof) return res.status(400).json({ ok: false, msg: 'Profile không tồn tại' });
  const deviceId = resolveDeviceId(row);
  const applied = [], skipped = [];
  db.transaction(() => {
    db.prepare('UPDATE features SET enabled = 0 WHERE device_id = ?').run(deviceId);
    for (const m of prof.mods) {
      if (!FEATURES[m]) { skipped.push(m); continue; }
      if (!canUse(row.plan, m) || isFeatureKilled(m)) { skipped.push(m); continue; }
      upsertFeature.run({ deviceId, featureId: m, enabled: 1, config: null, now: Date.now() });
      q.logModUsage.run(row.key, deviceId, null, m, 1, Date.now());
      applied.push(m);
    }
  })();
  auditLog('PROFILE_APPLY', { ip: req.ip, key: row.key, profile, applied });
  res.json({ ok: true, profile, description: prof.description, applied, skipped });
});

/* Heartbeat */
app.post('/api/mod/heartbeat', keyLimiter, validate(S.heartbeat), (req, res) => {
  const { key, sid, game, gameVersion, activeMods, fps, memoryKb } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  q.insertHeartbeat.run({ key: row.key, sid, game: game || null, gameVersion: gameVersion || null, activeMods: JSON.stringify(activeMods), fps: fps || null, memoryKb: memoryKb || null, lastSeen: Date.now() });
  res.json({ ok: true, ttl: 60 });
});

/* Report */
app.post('/api/mod/report', keyLimiter, validate(S.modReport), (req, res) => {
  const { key, modId, game, gameVersion, status, errorMsg } = req.body;
  const { row } = lookupKey(key);
  if (!row) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  q.insertModReport.run(row.key, modId, game || null, gameVersion || null, status, errorMsg || null, Date.now());
  bump('mod_report_' + status);
  res.json({ ok: true });
});

/* Payload mod */
app.post('/api/mod/payload', keyLimiter, keyRateLimit(), validate(z.object({
  key: keySchema, modId: z.string().max(32), game: z.string().max(32), gameVersion: z.string().max(32)
})), (req, res) => {
  const { key, modId, game, gameVersion } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!FEATURES[modId]) return res.status(400).json({ ok: false, msg: 'Mod không tồn tại' });
  const payload = q.getPayload.get(modId, game, gameVersion);
  if (!payload) return res.status(404).json({ ok: false, msg: 'Chưa có payload cho version này', gameVersion });
  const expected = signPayload(modId, game, gameVersion, payload.payload_hash);
  if (expected !== payload.signature) return res.status(500).json({ ok: false, msg: 'Payload hỏng' });
  const offsets = getOffsetsForGame(game, gameVersion);
  const requirements = q.getRequirements.all(modId);
  const missing = requirements.filter(r => !offsets.offsets.find(o => o.offset_name === r.offset_name));
  if (missing.length) return res.status(426).json({ ok: false, msg: 'Thiếu offset', missing: missing.map(m => m.offset_name) });
  auditLog('MOD_PAYLOAD', { ip: req.ip, key: row.key, modId, game, gameVersion });
  bump('mod_payload_total');
  res.json({ ok: true, modId, game, gameVersion, payloadType: payload.payload_type, payloadBase64: payload.payload_data, payloadHash: payload.payload_hash, signature: payload.signature, offsets: offsets.offsets.map(o => ({ name: o.offset_name, value: o.offset_value, module: o.module })), offsetsFallback: offsets.fallback, offsetsVersion: offsets.version });
});

/* Preset apply / announcements / app check / crash / killswitch / config (giữ nguyên) */
app.post('/api/preset/apply', keyLimiter, validate(S.presetApply), (req, res) => {
  const { key, presetId } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const preset = q.getPreset.get(presetId);
  if (!preset) return res.status(404).json({ ok: false, msg: 'Preset không tồn tại' });
  if ((PLAN_RANK[row.plan] ?? 0) < (PLAN_RANK[preset.require_plan] ?? 0)) return res.status(403).json({ ok: false, msg: `Preset cần gói ${preset.require_plan}` });
  const mods = JSON.parse(preset.mods);
  const deviceId = resolveDeviceId(row);
  const applied = [], skipped = [];
  db.transaction(() => {
    for (const m of mods) {
      if (!FEATURES[m.id] || !canUse(row.plan, m.id) || isFeatureKilled(m.id)) { skipped.push(m.id); continue; }
      let cfg = null;
      if (m.config) { const v = validateModConfig(m.id, m.config); cfg = v.ok ? JSON.stringify(v.data) : null; }
      upsertFeature.run({ deviceId, featureId: m.id, enabled: m.enabled ? 1 : 0, config: cfg, now: Date.now() });
      applied.push(m.id);
    }
  })();
  auditLog('PRESET_APPLY', { ip: req.ip, key: row.key, presetId, applied });
  res.json({ ok: true, preset: preset.name, applied, skipped });
});

app.post('/api/announcements', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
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
  const cmp = (a, b) => { const pa = a.split('.').map(Number), pb = b.split('.').map(Number); for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const d = (pa[i] || 0) - (pb[i] || 0); if (d) return d; } return 0; };
  const outdated = cmp(currentVersion, latest.version) < 0;
  const tooOld = cmp(currentVersion, latest.min_supported) < 0;
  res.json({ ok: true, latest: { version: latest.version, downloadUrl: latest.download_url, notes: latest.notes }, updateRequired: outdated && (!!latest.force_update || tooOld), updateAvailable: outdated, forceUpdate: !!latest.force_update, minSupported: latest.min_supported });
});

app.post('/api/crash', keyLimiter, validate(S.crash), (req, res) => {
  const { key, appVersion, game, stack, context } = req.body;
  let deviceId = null;
  if (key) { const r = lookupKey(key); if (r.row) deviceId = resolveDeviceId(r.row); }
  const id = 'C-' + crypto.randomBytes(8).toString('hex');
  q.insertCrash.run({ id, key: key || null, deviceId, appVersion: appVersion || null, game: game || null, stack, context: context ? JSON.stringify(context) : null, createdAt: Date.now() });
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
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  db.prepare(`INSERT INTO configs (device_id, config, updated_at) VALUES (?, ?, ?) ON CONFLICT(device_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`)
    .run(resolveDeviceId(row), JSON.stringify(p.data.config), Date.now());
  res.json({ ok: true, msg: 'Đã lưu config' });
});

app.post('/api/config/load', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const r = db.prepare('SELECT config, updated_at FROM configs WHERE device_id = ?').get(resolveDeviceId(row));
  if (!r) return res.json({ ok: true, config: null });
  res.json({ ok: true, config: JSON.parse(r.config), updatedAt: r.updated_at });
});

app.post('/api/device-info', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!row.iccid || !row.meid) return res.json({ ok: true, bound: false });
  res.json({ ok: true, bound: true, deviceId: makeDeviceId(row.iccid, row.meid), deviceName: row.device_name, iccidMasked: maskId(row.iccid), meidMasked: maskId(row.meid), registeredAt: row.registered_at, plan: row.plan, hardLock: !!row.hard_lock, changeCount: row.change_count, maxChanges: row.max_changes, remainChanges: remainChanges(row), renewCount: row.renew_count, lastRenewAt: row.last_renew_at });
});

app.post('/api/refresh-key', keyLimiter, (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const t = issueTokens(row);
  res.json({ ok: true, ...t, expire: new Date(row.expires_at).getTime(), plan: row.plan });
});

/* Telemetry */
app.post('/api/telemetry', keyLimiter, validate(S.telemetry), (req, res) => {
  const { key, deviceId, event, data } = req.body;
  let resolvedDevice = deviceId || null;
  if (key) { const r = lookupKey(key); if (r.row) resolvedDevice = resolveDeviceId(r.row); }
  q.insertTelemetry.run(key || null, resolvedDevice, event, data ? JSON.stringify(data) : null, Date.now());
  res.json({ ok: true });
});

/* =====================================================================
 * 16. PROXY ROUTES
 * ===================================================================== */
function checkProxyWhitelist(row, req) {
  const list = q.whitelistByKey.all(row.key).map(r => r.ip);
  if (!list.length) return true;
  const ip = req.ip || '';
  return list.some(allowed => ip === allowed || ip.endsWith(allowed));
}
app.post('/api/proxy/request', proxyLimiter, keyRateLimit(), validate(S.proxyRequest), async (req, res) => {
  const { key, url, method, headers, body, timeoutMs } = req.body;
  let { rotation } = req.body;
  const { row, status, msg } = lookupKey(key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!canUse(row.plan, 'proxy_http')) return res.status(403).json({ ok: false, msg: `Gói ${row.plan} không dùng proxy` });
  if (rotation === 'auto' && !canUse(row.plan, 'proxy_rotate')) rotation = 'sticky';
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
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  const all = listEnabledDecrypted().filter(x => (PLAN_RANK[row.plan] ?? 0) >= (PLAN_RANK[x.require_plan] ?? 0));
  res.json({ ok: true, plan: row.plan, total: all.length, proxies: all.map(x => ({ id: x.id, protocol: x.protocol, host: x.host, port: x.port, label: x.label, health: x.health, latencyMs: x.latency_ms, successCount: x.success_count, failCount: x.fail_count })) });
});
app.post('/api/proxy/my-ip', proxyLimiter, async (req, res) => {
  const p = compatKeySchema.safeParse(req.body ?? {});
  if (!p.success) return res.status(400).json({ ok: false, msg: p.error.issues[0].message });
  const { row, status, msg } = lookupKey(p.data.key);
  if (!row) return res.status(status).json({ ok: false, msg });
  if (!checkProxyWhitelist(row, req)) return res.status(403).json({ ok: false, msg: 'IP không được phép' });
  const proxy = pickProxy(row.plan, row.key, 'auto');
  if (!proxy) return res.status(503).json({ ok: false, msg: 'Không có proxy' });
  try { const r = await proxyFetch(proxy, { url: 'https://api.ipify.org?format=json', method: 'GET', timeoutMs: 10000 }); res.json({ ok: true, proxyId: proxy.id, ip: r.body.toString('utf8') }); }
  catch (e) { res.status(502).json({ ok: false, msg: e.message }); }
});

/* =====================================================================
 * 17. ADMIN ROUTER
 * ===================================================================== */
const TABLE_COLUMNS = {
  keys: ['key','plan','duration_days','used','expires_at','iccid','meid','device_name','hwid','registered_at','change_count','max_changes','hard_lock','created_at','renew_count','last_renew_at'],
  key_history: ['id','key','action','data','at'],
  matches: ['id','device_id','device_name','plan','category','result','kills','deaths','assists','duration','session_id','timestamp','idempotency_key'],
  replays: ['id','match_id','device_id','events','timestamp'],
  configs: ['device_id','config','updated_at'],
  features: ['device_id','feature_id','enabled','config','updated_at'],
  revoked_tokens: ['jti','exp'],
  proxies: ['id','protocol','host','port','username','password','label','weight','enabled','require_plan','health','last_check','latency_ms','success_count','fail_count','created_at'],
  proxy_whitelist: ['key','ip','created_at'],
  proxy_usage: ['id','key','proxy_id','target_host','status','latency_ms','at'],
  proxy_sticky: ['key','proxy_id','expires_at'],
  presets: ['id','name','description','game','mods','require_plan','created_at'],
  announcements: ['id','title','body','level','target','starts_at','expires_at','created_at'],
  injections: ['sid','key','device_id','game','mods','signature','ip','expires_at','used','created_at'],
  crash_reports: ['id','key','device_id','app_version','game','stack','context','created_at'],
  app_versions: ['id','platform','version','download_url','notes','force_update','min_supported','created_at'],
  kill_switch: ['id','reason','enabled','created_at'],
  mod_usage: ['id','key','device_id','game','feature_id','enabled','at'],
  game_offsets: ['id','game','game_version','offset_name','module','offset_value','signature','description','required','active','created_at'],
  mod_payloads: ['id','mod_id','game','game_version','payload_type','payload_data','payload_hash','signature','active','created_at'],
  feature_requirements: ['mod_id','offset_name','required'],
  revenue: ['id','key','amount','currency','plan','payment_method','transaction_id','note','created_at'],
  sessions: ['id','key','device_id','ip','user_agent','started_at','last_seen','ended_at'],
  daily_stats: ['date','active_keys','new_keys','expired_keys','renewed_keys','total_matches','total_crashes','total_injections','total_revenue','proxy_success_rate','avg_latency_ms','unique_devices','updated_at']
};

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
  q.resetChanges.run(row.key); addHistory(row.key, 'RESET_CHANGES');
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

/* Stats cũ + mở rộng */
admin.post('/stats', (req, res) => {
  const now = new Date().toISOString();
  const one = (sql, ...p) => db.prepare(sql).get(...p).c;
  const byPlan = Object.fromEntries(db.prepare('SELECT plan, COUNT(*) c FROM keys GROUP BY plan').all().map(r => [r.plan, r.c]));
  const topCategories = db.prepare('SELECT category, COUNT(*) c FROM matches GROUP BY category ORDER BY c DESC LIMIT 10').all();
  const topMods = q.modUsageTop.all(Date.now() - 7 * 86400000);
  res.json({
    ok: true, total: one('SELECT COUNT(*) c FROM keys'), active: one('SELECT COUNT(*) c FROM keys WHERE expires_at > ?', now),
    expired: one('SELECT COUNT(*) c FROM keys WHERE expires_at <= ?', now), unused: one('SELECT COUNT(*) c FROM keys WHERE used = 0'),
    bound: one('SELECT COUNT(*) c FROM keys WHERE iccid IS NOT NULL'), hardLocked: one('SELECT COUNT(*) c FROM keys WHERE hard_lock = 1'),
    byPlan, uptime: Math.floor(process.uptime()), totalMatches: one('SELECT COUNT(*) c FROM matches'),
    totalReplays: one('SELECT COUNT(*) c FROM replays'), revokedTokens: one('SELECT COUNT(*) c FROM revoked_tokens'),
    totalProxies: one('SELECT COUNT(*) c FROM proxies'), enabledProxies: one('SELECT COUNT(*) c FROM proxies WHERE enabled = 1'),
    totalInjections: one('SELECT COUNT(*) c FROM injections'), totalCrashes: one('SELECT COUNT(*) c FROM crash_reports'),
    activeKills: one('SELECT COUNT(*) c FROM kill_switch WHERE enabled = 1'), totalPresets: one('SELECT COUNT(*) c FROM presets'),
    totalRevenue: db.prepare('SELECT COALESCE(SUM(amount),0) s FROM revenue').get().s,
    liveMods: q.liveHeartbeats.all(Date.now() - 120000).length,
    topCategories, topMods, requests: metrics.requests, errors: metrics.errors, slow: metrics.slow, counters: metrics.counters
  });
});

/* Dashboard metrics mới */
admin.post('/metrics/dashboard', validate(z.object({ range: z.enum(['1d','7d','30d','90d']).default('7d') })), (req, res) => {
  const days = { '1d': 1, '7d': 7, '30d': 30, '90d': 90 }[req.body.range];
  const since = Date.now() - days * 86400000;
  const daily = db.prepare('SELECT * FROM daily_stats WHERE updated_at >= ? ORDER BY date ASC').all(since);
  const revenueTotal = db.prepare('SELECT COALESCE(SUM(amount),0) s FROM revenue WHERE created_at >= ?').get(since).s;
  const newKeys = db.prepare("SELECT COUNT(*) c FROM keys WHERE created_at >= ?").get(new Date(since).toISOString()).c;
  const activeKeys = db.prepare("SELECT COUNT(*) c FROM keys WHERE expires_at > ?").get(new Date().toISOString()).c;
  res.json({ ok: true, range: req.body.range, revenueTotal, newKeys, activeKeys, daily });
});

admin.post('/metrics/retention', (req, res) => {
  const rows = db.prepare(`SELECT date(started_at/1000, 'unixepoch') d, COUNT(DISTINCT key) users FROM sessions WHERE started_at >= ? GROUP BY d ORDER BY d DESC LIMIT 30`).all(Date.now() - 30 * 86400000);
  res.json({ ok: true, dailyActiveUsers: rows });
});

admin.post('/revenue/add', validate(S.revenueAdd), (req, res) => {
  const b = req.body;
  const row = q.getKey.get(b.key);
  if (!row) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  q.insertRevenue.run({ key: b.key, amount: b.amount, currency: b.currency, plan: b.plan || row.plan, paymentMethod: b.paymentMethod, transactionId: b.transactionId || null, note: b.note || null, createdAt: Date.now() });
  auditLog('REVENUE_ADD', { ip: req.ip, key: b.key, amount: b.amount });
  res.json({ ok: true });
});
admin.post('/revenue/list', validate(z.object({ limit: limitSchema(100, 1000) })), (req, res) => {
  const rows = q.listRevenue.all(req.body.limit);
  res.json({ ok: true, total: rows.length, revenue: rows });
});

/* Offsets */
admin.post('/offsets/set', validate(S.offsetsSet), (req, res) => {
  const b = req.body;
  q.upsertOffset.run({ game: b.game, gameVersion: b.gameVersion, offsetName: b.offsetName, offsetValue: b.offsetValue ?? null, signature: b.signature ?? null, module: b.module, description: b.description ?? null, active: b.active ? 1 : 0, createdAt: Date.now() });
  auditLog('OFFSET_SET', { ip: req.ip, game: b.game, version: b.gameVersion, name: b.offsetName });
  res.json({ ok: true });
});
admin.post('/offsets/list', (req, res) => {
  res.json({ ok: true, offsets: q.listOffsets.all() });
});

/* Payload */
admin.post('/payload/set', validate(S.payloadSet), (req, res) => {
  const b = req.body;
  const buf = Buffer.from(b.dataBase64, 'base64');
  const hash = crypto.createHash('sha256').update(buf).digest('hex');
  const sig = signPayload(b.modId, b.game, b.gameVersion, hash);
  q.insertPayload.run({ modId: b.modId, game: b.game, gameVersion: b.gameVersion, type: b.type, data: b.dataBase64, hash, sig, createdAt: Date.now() });
  auditLog('PAYLOAD_SET', { ip: req.ip, modId: b.modId, game: b.game, version: b.gameVersion, hash });
  res.json({ ok: true, hash, signature: sig });
});

/* Reports */
admin.post('/mod/reports', validate(z.object({ modId: z.string().max(32), status: z.enum(['ok','error']).default('error'), limit: limitSchema(100, 500) })), (req, res) => {
  res.json({ ok: true, reports: q.listModReports.all(req.body.modId, req.body.status, req.body.limit) });
});
admin.post('/mod/heartbeats', (req, res) => {
  res.json({ ok: true, live: q.liveHeartbeats.all(Date.now() - 120000) });
});

/* Telemetry */
admin.post('/telemetry/list', validate(z.object({ event: z.string().max(64), limit: limitSchema(100, 1000) })), (req, res) => {
  res.json({ ok: true, events: q.listTelemetry.all(req.body.event, req.body.limit) });
});

/* Backup / Restore */
admin.post('/backup', (req, res) => {
  const tables = {};
  Object.keys(TABLE_COLUMNS).forEach(t => { try { tables[t] = db.prepare(`SELECT * FROM ${t}`).all(); } catch {} });
  auditLog('BACKUP', { ip: req.ip });
  res.json({ ok: true, backup: { version: VERSION, timestamp: new Date().toISOString(), tables } });
});
admin.post('/restore', express.json({ limit: '50mb' }), validate(S.restore), (req, res) => {
  const { tables } = req.body.backup;
  if (!Array.isArray(tables.keys)) return res.status(400).json({ ok: false, msg: 'Backup thiếu bảng keys' });
  try { for (const [t, cols] of Object.entries(TABLE_COLUMNS)) { const rows = tables[t] || []; if (!Array.isArray(rows)) throw new Error(`Bảng ${t} không phải mảng`); } }
  catch (e) { return res.status(400).json({ ok: false, msg: 'Backup không hợp lệ: ' + e.message }); }
  try {
    db.transaction(() => {
      for (const [t, cols] of Object.entries(TABLE_COLUMNS)) {
        db.prepare(`DELETE FROM ${t}`).run();
        const ins = db.prepare(`INSERT INTO ${t} (${cols.join(',')}) VALUES (${cols.map(c => '@' + c).join(',')})`);
        for (const row of tables[t] || []) ins.run(Object.fromEntries(cols.map(c => [c, row[c] === undefined ? null : row[c]])));
      }
    })();
  } catch (e) { logErr('restore failed', { err: e.message }); return res.status(500).json({ ok: false, msg: 'Restore thất bại: ' + e.message }); }
  auditLog('RESTORE', { ip: req.ip });
  res.json({ ok: true, msg: 'Đã restore' });
});

/* Proxy admin */
admin.post('/proxy/add', validate(S.proxyAdd), (req, res) => {
  const b = req.body;
  const id = b.id || 'P-' + crypto.randomBytes(6).toString('hex');
  try {
    q.insertProxy.run({ id, protocol: b.protocol, host: b.host, port: b.port, username: encCred(b.username || null), password: encCred(b.password || null), label: b.label || null, weight: b.weight, enabled: b.enabled ? 1 : 0, requirePlan: b.requirePlan, createdAt: new Date().toISOString() });
  } catch (e) { return res.status(409).json({ ok: false, msg: 'Không thêm được proxy: ' + e.message }); }
  auditLog('PROXY_ADD', { ip: req.ip, id, host: b.host, port: b.port, protocol: b.protocol });
  res.json({ ok: true, msg: 'Đã thêm proxy', id });
});
admin.post('/proxy/update', validate(S.proxyUpdate), (req, res) => {
  const b = req.body;
  if (!q.getProxy.get(b.id)) return res.status(404).json({ ok: false, msg: 'Proxy không tồn tại' });
  q.updateProxy.run({ id: b.id, enabled: b.enabled === undefined ? null : (b.enabled ? 1 : 0), weight: b.weight ?? null, requirePlan: b.requirePlan ?? null, label: b.label ?? null });
  auditLog('PROXY_UPDATE', { ip: req.ip, id: b.id });
  res.json({ ok: true, msg: 'Đã cập nhật' });
});
admin.post('/proxy/delete', validate(S.proxyDelete), (req, res) => {
  const r = q.deleteProxy.run(req.body.id);
  auditLog('PROXY_DELETE', { ip: req.ip, id: req.body.id });
  res.json({ ok: true, removed: r.changes });
});
admin.post('/proxy/list', validate(S.proxyList), (req, res) => {
  const rows = listProxiesDecrypted();
  const filtered = req.body.enabled === undefined ? rows : rows.filter(r => !!r.enabled === req.body.enabled);
  res.json({ ok: true, total: filtered.length, proxies: filtered.map(p => ({ id: p.id, protocol: p.protocol, host: p.host, port: p.port, label: p.label, weight: p.weight, enabled: !!p.enabled, requirePlan: p.require_plan, health: p.health, latencyMs: p.latency_ms, successCount: p.success_count, failCount: p.fail_count, lastCheck: p.last_check, hasAuth: !!(p.username), createdAt: p.created_at })) });
});
admin.post('/proxy/test', validate(S.proxyTest), async (req, res) => {
  const p = getProxyDecrypted(req.body.id);
  if (!p) return res.status(404).json({ ok: false, msg: 'Proxy không tồn tại' });
  const result = await checkProxyHealth(p);
  res.json({ ok: result.ok, id: p.id, latencyMs: result.latency || null, err: result.err || null });
});
admin.post('/proxy/check-all', async (req, res) => {
  const all = listProxiesDecrypted();
  const results = [];
  for (const p of all) { const r = await checkProxyHealth(p); results.push({ id: p.id, ok: r.ok, latencyMs: r.latency || null, err: r.err || null }); }
  auditLog('PROXY_CHECK_ALL', { ip: req.ip, count: results.length });
  res.json({ ok: true, total: results.length, results });
});
admin.post('/proxy/whitelist-set', validate(S.proxyIpWhitelist), (req, res) => {
  const { key, ips } = req.body;
  if (!q.getKey.get(key)) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  db.transaction(() => {
    q.clearWhitelist.run(key);
    const now = new Date().toISOString();
    ips.forEach(ip => q.addWhitelist.run(key, ip, now));
  })();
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

/* Presets / Ann / AppVersion / KillSwitch / Crash */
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

/* ==========================================
 * v8.0: ADMIN NÂNG CAO (API BỔ SUNG)
 * ========================================== */

// 1. Quản lý thiết bị
admin.post('/devices/list', (req, res) => {
    const rows = db.prepare('SELECT device_id, MAX(device_name) name, MAX(ip) ip, MAX(registered_at) time, MAX(key) key FROM keys WHERE iccid IS NOT NULL GROUP BY device_id ORDER BY time DESC LIMIT 100').all();
    res.json({ ok: true, devices: rows });
});

admin.post('/devices/kick', validate(z.object({ key: z.string() })), (req, res) => {
    const row = q.getKey.get(req.body.key);
    if (!row) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
    db.prepare('UPDATE keys SET iccid = NULL, meid = NULL, device_name = NULL WHERE key = ?').run(row.key);
    auditLog('KICK_DEVICE', { ip: req.ip, key: row.key });
    res.json({ ok: true, msg: 'Đã kick thiết bị' });
});

// 2. Push Notification
admin.post('/push', validate(z.object({ title: z.string(), body: z.string() })), (req, res) => {
    const id = 'A-' + crypto.randomBytes(6).toString('hex');
    q.insertAnn.run({ id, title: req.body.title, body: req.body.body, level: 'info', target: 'all', startsAt: Date.now(), expiresAt: Date.now() + 86400000, createdAt: Date.now() });
    res.json({ ok: true, msg: 'Đã gửi thông báo' });
});

// 3. Blacklist
db.exec('CREATE TABLE IF NOT EXISTS blacklist (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT, value TEXT UNIQUE, reason TEXT, created_at INTEGER)');

// 3. Blacklist
db.exec('CREATE TABLE IF NOT EXISTS blacklist (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT, value TEXT UNIQUE, reason TEXT, created_at INTEGER)');

admin.post('/blacklist/add', validate(z.object({ 
    type: z.enum(['ip','hwid']), 
    value: z.string(), 
    reason: z.string().optional() 
})), (req, res) => {
    db.prepare('INSERT OR IGNORE INTO blacklist (type, value, reason, created_at) VALUES (?, ?, ?, ?)').run(req.body.type, req.body.value, req.body.reason || 'Admin add', Date.now());
    res.json({ ok: true, msg: 'Đã thêm Blacklist' });
});

admin.post('/blacklist/list', (req, res) => {
    res.json({ ok: true, list: db.prepare('SELECT * FROM blacklist ORDER BY created_at DESC').all() });
});

admin.post('/blacklist/delete', validate(z.object({ id: z.coerce.number() })), (req, res) => {
    db.prepare('DELETE FROM blacklist WHERE id = ?').run(req.body.id);
    res.json({ ok: true });
});

// 4. Health Check
admin.post('/health', (req, res) => {
    try {
        const mem = process.memoryUsage();
        res.json({ 
            ok: true, 
            uptime: process.uptime(), 
            ram: Math.round(mem.rss / 1024 / 1024) + ' MB', 
            dbSize: fs.statSync(DB_PATH).size, 
            connections: q.liveHeartbeats.all(Date.now() - 120000).length 
        });
    } catch (e) {
        res.status(500).json({ ok: false, msg: e.message });
    }
});
app.use('/api/admin', admin);
/* =====================================================================
 * 18. METRICS + HEALTH
 * ===================================================================== */
app.get('/metrics', (req, res) => {
  const now = new Date().toISOString();
  const lines = [
    '# HELP license_server_uptime_seconds Server uptime', '# TYPE license_server_uptime_seconds gauge',
    `license_server_uptime_seconds ${Math.floor((Date.now() - metrics.startAt) / 1000)}`,
    '# HELP license_server_requests_total Total requests', '# TYPE license_server_requests_total counter',
    `license_server_requests_total ${metrics.requests}`,
    '# HELP license_server_errors_total Total 5xx', '# TYPE license_server_errors_total counter',
    `license_server_errors_total ${metrics.errors}`,
    '# HELP license_server_slow_requests_total Slow requests', '# TYPE license_server_slow_requests_total counter',
    `license_server_slow_requests_total ${metrics.slow}`,
    '# HELP license_server_keys_total Total keys', '# TYPE license_server_keys_total gauge',
    `license_server_keys_total ${db.prepare('SELECT COUNT(*) c FROM keys').get().c}`,
    '# HELP license_server_keys_active Active keys', '# TYPE license_server_keys_active gauge',
    `license_server_keys_active ${db.prepare('SELECT COUNT(*) c FROM keys WHERE expires_at > ?').get(now).c}`,
    '# HELP license_server_matches_total Total matches', '# TYPE license_server_matches_total counter',
    `license_server_matches_total ${db.prepare('SELECT COUNT(*) c FROM matches').get().c}`,
    '# HELP license_server_proxies_enabled Enabled proxies', '# TYPE license_server_proxies_enabled gauge',
    `license_server_proxies_enabled ${db.prepare('SELECT COUNT(*) c FROM proxies WHERE enabled = 1').get().c}`,
    '# HELP license_server_injections_total Total injections', '# TYPE license_server_injections_total counter',
    `license_server_injections_total ${db.prepare('SELECT COUNT(*) c FROM injections').get().c}`,
    '# HELP license_server_revenue_total Revenue sum', '# TYPE license_server_revenue_total counter',
    `license_server_revenue_total ${db.prepare('SELECT COALESCE(SUM(amount),0) s FROM revenue').get().s}`,
    '# HELP license_server_live_mods Live mod heartbeats', '# TYPE license_server_live_mods gauge',
    `license_server_live_mods ${q.liveHeartbeats.all(Date.now() - 120000).length}`
  ];
  for (const [k, v] of Object.entries(metrics.counters)) lines.push(`license_server_counter{name="${k}"} ${v}`);
  res.set('Content-Type', 'text/plain; version=0.0.4');
  res.send(lines.join('\n') + '\n');
});

app.get('/api/status', (req, res) => {
  res.json({ online: true, version: VERSION, uptime: Math.floor(process.uptime()), serverTime: new Date().toISOString(),
    totalKeys: db.prepare('SELECT COUNT(*) c FROM keys').get().c,
    totalMatches: db.prepare('SELECT COUNT(*) c FROM matches').get().c,
    totalProxies: db.prepare('SELECT COUNT(*) c FROM proxies').get().c,
    totalGames: Object.keys(GAMES).length, totalMods: Object.keys(FEATURES).length,
    liveMods: q.liveHeartbeats.all(Date.now() - 120000).length });
});
app.get('/healthz', (req, res) => {
  try { db.prepare('SELECT 1').get(); res.json({ ok: true, db: 'ok', uptime: process.uptime() }); }
  catch (e) { res.status(503).json({ ok: false, db: 'fail', err: e.message }); }
});

/* =====================================================================
 * 19. 404 + ERROR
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
 * 20. CRON: purge + daily_stats + auto backup
 * ===================================================================== */
const purge = () => {
  const cutoff30d = new Date(Date.now() - 30 * 86400000).toISOString();
  const r1 = db.prepare('DELETE FROM keys WHERE expires_at IS NOT NULL AND expires_at < ?').run(cutoff30d);
  const r2 = q.purgeRevoked.run(Math.floor(Date.now() / 1000) - 86400);
  const r3 = db.prepare('DELETE FROM proxy_usage WHERE at < ?').run(Date.now() - 7 * 86400000);
  const r4 = db.prepare('DELETE FROM proxy_sticky WHERE expires_at < ?').run(Date.now());
  const r5 = q.purgeInject.run(Date.now() - 10 * 60 * 1000);
  const r6 = q.rlPurge.run(Math.floor(Date.now() / 60000) - 10);
  const r7 = db.prepare('DELETE FROM mod_heartbeat WHERE last_seen < ?').run(Date.now() - 24 * 3600000);
  const r8 = db.prepare('DELETE FROM sessions WHERE ended_at IS NOT NULL AND ended_at < ?').run(Date.now() - 90 * 86400000);
  if (r1.changes || r2.changes || r3.changes) logInfo('cleanup', { keys: r1.changes, revoked: r2.changes, usage: r3.changes, hb: r7.changes, sess: r8.changes });
};

/* Tính daily_stats */
function computeDailyStats(dateStr) {
  // dateStr: YYYY-MM-DD
  const start = new Date(dateStr + 'T00:00:00Z').getTime();
  const end = start + 86400000;
  const activeKeys = db.prepare('SELECT COUNT(*) c FROM keys WHERE expires_at > ?').get(new Date().toISOString()).c;
  const newKeys = db.prepare('SELECT COUNT(*) c FROM keys WHERE created_at >= ? AND created_at < ?').get(new Date(start).toISOString(), new Date(end).toISOString()).c;
  const expiredKeys = db.prepare('SELECT COUNT(*) c FROM keys WHERE expires_at >= ? AND expires_at < ?').get(new Date(start).toISOString(), new Date(end).toISOString()).c;
  const renewedKeys = db.prepare('SELECT COUNT(*) c FROM keys WHERE last_renew_at >= ? AND last_renew_at < ?').get(new Date(start).toISOString(), new Date(end).toISOString()).c;
  const totalMatches = db.prepare('SELECT COUNT(*) c FROM matches WHERE timestamp >= ? AND timestamp < ?').get(start, end).c;
  const totalCrashes = db.prepare('SELECT COUNT(*) c FROM crash_reports WHERE created_at >= ? AND created_at < ?').get(start, end).c;
  const totalInjections = db.prepare('SELECT COUNT(*) c FROM injections WHERE created_at >= ? AND created_at < ?').get(start, end).c;
  const totalRevenue = db.prepare('SELECT COALESCE(SUM(amount),0) s FROM revenue WHERE created_at >= ? AND created_at < ?').get(start, end).s;
  const proxyStats = db.prepare('SELECT SUM(success_count) s, SUM(fail_count) f, AVG(latency_ms) l FROM proxies').get();
  const total = (proxyStats.s || 0) + (proxyStats.f || 0);
  const proxySuccessRate = total > 0 ? (proxyStats.s || 0) / total : null;
  const avgLatencyMs = proxyStats.l ? Math.round(proxyStats.l) : null;
  const uniqueDevices = db.prepare('SELECT COUNT(DISTINCT device_id) c FROM matches WHERE timestamp >= ? AND timestamp < ?').get(start, end).c;
  q.upsertDaily.run({ date: dateStr, activeKeys, newKeys, expiredKeys, renewedKeys, totalMatches, totalCrashes, totalInjections, totalRevenue, proxySuccessRate, avgLatencyMs, uniqueDevices, updatedAt: Date.now() });
}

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

/* Chạy cron */
setInterval(purge, 6 * 60 * 60 * 1000).unref();
setInterval(autoBackup, 24 * 60 * 60 * 1000).unref();
setInterval(() => { try { db.pragma('wal_checkpoint(TRUNCATE)'); } catch (e) { logErr('wal checkpoint', { err: e.message }); } }, 60 * 60 * 1000).unref();
setInterval(() => { listProxiesDecrypted().filter(p => p.enabled).forEach(p => checkProxyHealth(p).catch(() => {})); }, 5 * 60 * 1000).unref();

/* Tính daily_stats mỗi 15 phút cho hôm qua + hôm nay */
setInterval(() => {
  try {
    const today = new Date().toISOString().slice(0, 10);
    const yesterday = new Date(Date.now() - 86400000).toISOString().slice(0, 10);
    computeDailyStats(yesterday);
    computeDailyStats(today);
  } catch (e) { logErr('daily_stats fail', { err: e.message }); }
}, 15 * 60 * 1000).unref();

/* =====================================================================
 * 21. START
 * ===================================================================== */
const server = app.listen(PORT, '0.0.0.0', () => {
  const n = t => db.prepare(`SELECT COUNT(*) c FROM ${t}`).get().c;
  console.log('==================================================');
  console.log(`  🚀 License Server v${VERSION} (ASTRA GAME MOD EDITION — FULL UPGRADE)`);
  console.log(`  📡 Port: ${PORT} | Env: ${NODE_ENV}`);
  console.log(`  💾 DB: ${DB_PATH}`);
  console.log(`  🎮 Games: ${Object.keys(GAMES).length} | Mods: ${Object.keys(FEATURES).length} | Profiles: ${Object.keys(MOD_PROFILES).length}`);
  console.log(`  📊 Keys: ${n('keys')} | Matches: ${n('matches')} | Proxies: ${n('proxies')} | Injections: ${n('injections')}`);
  console.log(`  💰 Revenue rows: ${n('revenue')} | Sessions: ${n('sessions')} | Offsets: ${n('game_offsets')}`);
  console.log(`  🔐 Proxy creds: AES-256-GCM | Proxy max size: ${PROXY_MAX_BYTES} bytes`);
  console.log('==================================================');
  console.log('👉 Đang chờ App kết nối...');
  console.log('🔑 Demo keys: DEMO-VIP-0001 | ASTRA-VIP-8888');
  try { computeDailyStats(new Date().toISOString().slice(0, 10)); } catch {}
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
