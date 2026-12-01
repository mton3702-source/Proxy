/**
 * ASTRA NOX SERVER v2.0.0
 * Backend API cho client ASTRA
 * 
 * Endpoints:
 *   POST /api/check-key       - Xác thực key + HWID lock
 *   POST /api/device/register - Đăng ký ICCID/MEID
 *   POST /api/inject          - Ghi log inject + trả config
 *   POST /api/antibann        - Xử lý file anti-ban
 *   POST /api/sync            - Đồng bộ file cấu hình
 *   GET  /api/status          - Health check
 *   GET  /api/keys/list       - (Admin) danh sách key
 *   POST /api/keys/add        - (Admin) thêm key
 *   POST /api/keys/remove     - (Admin) xóa key
 */

const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');

const app = express();
app.use(cors());
app.use(express.json({ limit: '20mb' }));

// ---------- Config ----------
const PORT = process.env.PORT || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'astra-admin-secret-change-me';
const KEYS_FILE = path.join(__dirname, 'keys.json');
const DEVICES_DB = path.join(__dirname, 'devices.json');
const LOG_FILE = path.join(__dirname, 'inject.log');
const SALT = 'ASTRA_NOX_SALT_2025';

// ---------- Rate limiters ----------
const loginLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  message: { ok: false, msg: 'Quá nhiều lần thử. Đợi 1 phút.' }
});
const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 100,
  message: { ok: false, msg: 'Rate limit exceeded' }
});

// ---------- Helpers ----------
function loadKeys() {
  try {
    const raw = fs.readFileSync(KEYS_FILE, 'utf8');
    const data = JSON.parse(raw);
    if (Array.isArray(data)) return data;
    if (data.keys && Array.isArray(data.keys)) return data.keys;
    return [];
  } catch (e) {
    console.error('loadKeys error:', e.message);
    return [];
  }
}
function saveKeys(keys) {
  fs.writeFileSync(KEYS_FILE, JSON.stringify(keys, null, 2));
}
function loadDevices() {
  try { return JSON.parse(fs.readFileSync(DEVICES_DB, 'utf8')); }
  catch { return {}; }
}
function saveDevices(d) {
  fs.writeFileSync(DEVICES_DB, JSON.stringify(d, null, 2));
}
function appendLog(line) {
  try {
    fs.appendFileSync(LOG_FILE, `[${new Date().toISOString()}] ${line}\n`);
  } catch (e) { console.error('appendLog:', e.message); }
}
function hashKey(k) {
  return crypto.createHash('sha256').update(k + '|' + SALT).digest('hex');
}
function findKey(keys, val) {
  return keys.find(item =>
    typeof item === 'string' ? item === val : item.key === val
  );
}
function isExpired(item) {
  const exp = typeof item === 'object' && item.expire
    ? new Date(item.expire).getTime() : null;
  return exp && Date.now() > exp;
}

// ---------- Middleware admin ----------
function requireAdmin(req, res, next) {
  const token = req.headers['x-admin-token'];
  if (token !== ADMIN_TOKEN) {
    return res.status(401).json({ ok: false, msg: 'Unauthorized' });
  }
  next();
}

// ================== API ENDPOINTS ==================

// --- Health ---
app.get('/api/status', (req, res) => {
  const keys = loadKeys();
  res.json({
    online: true,
    version: '2.0.0',
    uptime: process.uptime(),
    totalKeys: keys.length,
    serverTime: Date.now()
  });
});

// --- Check key ---
app.post('/api/check-key', loginLimiter, (req, res) => {
  const { key, hwid } = req.body || {};
  if (!key || !hwid) {
    return res.status(400).json({ ok: false, msg: 'Thiếu key hoặc HWID' });
  }

  const keys = loadKeys();
  const found = findKey(keys, key);
  if (!found) {
    appendLog(`FAIL_KEY key=${key.substring(0, 8)}*** hwid=${hwid}`);
    return res.status(401).json({ ok: false, msg: 'Key không hợp lệ' });
  }

  if (typeof found === 'object' && found.active === false) {
    return res.status(403).json({ ok: false, msg: 'Key đã bị vô hiệu hóa' });
  }

  if (isExpired(found)) {
    appendLog(`EXPIRED_KEY key=${key.substring(0, 8)}***`);
    return res.status(403).json({ ok: false, msg: 'Key đã hết hạn' });
  }

  // HWID lock
  const devices = loadDevices();
  const keyHash = hashKey(key);
  const maxDevices = (typeof found === 'object' && found.maxDevices) || 1;

  if (!devices[keyHash]) {
    devices[keyHash] = {
      hwidList: [hwid],
      firstSeen: Date.now(),
      lastSeen: Date.now()
    };
    saveDevices(devices);
  } else {
    const rec = devices[keyHash];
    if (!rec.hwidList.includes(hwid)) {
      if (rec.hwidList.length >= maxDevices) {
        appendLog(`HWID_LOCK key=${key.substring(0, 8)}*** hwid=${hwid}`);
        return res.status(403).json({
          ok: false,
          msg: `Key đã dùng trên ${maxDevices} thiết bị khác`
        });
      }
      rec.hwidList.push(hwid);
    }
    rec.lastSeen = Date.now();
    saveDevices(devices);
  }

  const expire = typeof found === 'object' && found.expire
    ? new Date(found.expire).getTime()
    : Date.now() + 3 * 24 * 3600 * 1000;

  appendLog(`OK_KEY hwid=${hwid} exp=${new Date(expire).toISOString()}`);

  res.json({
    ok: true,
    expire,
    plan: (typeof found === 'object' && found.plan) || 'STANDARD',
    msg: 'Xác thực thành công'
  });
});

// --- Register device ---
app.post('/api/device/register', generalLimiter, (req, res) => {
  const { iccid, meid, name, hwid } = req.body || {};
  if (!/^[0-9]{18,22}$/.test(iccid || '')) {
    return res.status(400).json({ ok: false, msg: 'ICCID không hợp lệ (18-22 số)' });
  }
  if (!/^[a-fA-F0-9]{14}$/.test(meid || '')) {
    return res.status(400).json({ ok: false, msg: 'MEID không hợp lệ (14 hex)' });
  }

  const token = crypto.randomBytes(16).toString('hex');
  appendLog(`DEVICE_REG iccid=${iccid.substring(0, 6)}*** meid=${meid} hwid=${hwid || 'n/a'}`);

  res.json({
    ok: true,
    token,
    msg: 'Đăng ký thiết bị thành công'
  });
});

// --- Inject ---
app.post('/api/inject', generalLimiter, (req, res) => {
  const { game, pkg, hwid, iccid, meid } = req.body || {};
  if (!game || !pkg) {
    return res.status(400).json({ ok: false, msg: 'Thiếu thông tin game' });
  }

  appendLog(`INJECT game=${game} pkg=${pkg} hwid=${hwid || 'n/a'} iccid=${(iccid || '').substring(0, 6)}***`);

  const configs = {
    'com.garena.game.kgvn': {
      modules: ['aimbot', 'wallhack', 'speedhack', 'antiban'],
      version: '2.0.0',
      checksum: crypto.createHash('md5').update('ffvn' + Date.now()).digest('hex')
    },
    'com.garena.game.lienquan': {
      modules: ['map_hack', 'skill_hack', 'antiban'],
      version: '2.0.0',
      checksum: crypto.createHash('md5').update('lq' + Date.now()).digest('hex')
    },
    'com.tencent.ig': {
      modules: ['aimbot', 'esp', 'antiban'],
      version: '2.0.0',
      checksum: crypto.createHash('md5').update('pubg' + Date.now()).digest('hex')
    }
  };

  res.json({
    ok: true,
    config: {
      game,
      pkg,
      injectedAt: Date.now(),
      ...(configs[pkg] || { modules: ['basic'], version: '2.0.0' })
    }
  });
});

// --- Anti-ban upload ---
app.post('/api/antibann', generalLimiter, (req, res) => {
  const { filename, size, hwid } = req.body || {};
  if (!filename) {
    return res.status(400).json({ ok: false, msg: 'Không có file' });
  }
  appendLog(`ANTIBAN file=${filename} size=${size || 0} hwid=${hwid || 'n/a'}`);
  res.json({ ok: true, msg: 'Anti-Ban đã kích hoạt', checksum: crypto.randomBytes(8).toString('hex') });
});

// --- Sync file ---
app.post('/api/sync', generalLimiter, (req, res) => {
  const { filename, size, hwid } = req.body || {};
  if (!filename) {
    return res.status(400).json({ ok: false, msg: 'Không có file' });
  }
  appendLog(`SYNC file=${filename} size=${size || 0} hwid=${hwid || 'n/a'}`);
  res.json({ ok: true, msg: 'Đồng bộ thành công', syncedAt: Date.now() });
});

// ================== ADMIN ENDPOINTS ==================

// --- List keys ---
app.get('/api/keys/list', requireAdmin, (req, res) => {
  res.json({ ok: true, keys: loadKeys() });
});

// --- Add key ---
app.post('/api/keys/add', requireAdmin, (req, res) => {
  const { key, expire, plan, maxDevices } = req.body || {};
  if (!key) return res.status(400).json({ ok: false, msg: 'Thiếu key' });

  const keys = loadKeys();
  if (findKey(keys, key)) {
    return res.status(409).json({ ok: false, msg: 'Key đã tồn tại' });
  }

  keys.push({
    key,
    expire: expire || new Date(Date.now() + 3 * 24 * 3600 * 1000).toISOString(),
    plan: plan || 'STANDARD',
    maxDevices: maxDevices || 1,
    active: true
  });
  saveKeys(keys);
  appendLog(`ADMIN_ADD_KEY key=${key.substring(0, 8)}***`);
  res.json({ ok: true, msg: 'Đã thêm key', total: keys.length });
});

// --- Remove key ---
app.post('/api/keys/remove', requireAdmin, (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(400).json({ ok: false, msg: 'Thiếu key' });

  let keys = loadKeys();
  const before = keys.length;
  keys = keys.filter(k =>
    typeof k === 'string' ? k !== key : k.key !== key
  );
  saveKeys(keys);
  appendLog(`ADMIN_REMOVE_KEY key=${key.substring(0, 8)}***`);
  res.json({ ok: true, removed: before - keys.length });
});

// --- Reset HWID lock ---
app.post('/api/keys/reset-hwid', requireAdmin, (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(400).json({ ok: false, msg: 'Thiếu key' });
  const devices = loadDevices();
  const keyHash = hashKey(key);
  if (devices[keyHash]) {
    delete devices[keyHash];
    saveDevices(devices);
  }
  appendLog(`ADMIN_RESET_HWID key=${key.substring(0, 8)}***`);
  res.json({ ok: true, msg: 'Đã reset HWID cho key' });
});

// ================== 404 & START ==================
app.use((req, res) => {
  res.status(404).json({ ok: false, msg: 'Endpoint không tồn tại' });
});

app.listen(PORT, () => {
  console.log(`\n╔══════════════════════════════════════════╗`);
  console.log(`║  🚀 ASTRA NOX SERVER v2.0.0              ║`);
  console.log(`║  Running: http://localhost:${PORT}         ║`);
  console.log(`║  Admin:   /api/keys/list                 ║`);
  console.log(`╚══════════════════════════════════════════╝\n`);
  console.log(`📁 Keys file:    ${KEYS_FILE}`);
  console.log(`📁 Devices DB:   ${DEVICES_DB}`);
  console.log(`📁 Log file:     ${LOG_FILE}`);
  console.log(`🔑 Admin token:  ${ADMIN_TOKEN.substring(0, 8)}***\n`);
});
