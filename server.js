const express = require('express');
const crypto  = require('crypto');
const cors    = require('cors');
const fs      = require('fs');
const path    = require('path');

const app  = express();
const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'ASTRA_ADMIN_SECRET_CHANGE_ME';

app.use(cors());
app.use(express.json({ limit: '1mb' }));

/* =====================================================================
 * 1. DATABASE
 * ===================================================================== */
const DB_FILE = path.join(__dirname, 'keys.json');

const DEFAULT_KEYS = [
  { key: "ASTRA-VIP-8888",  plan: "VIP",  durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: true,  registeredAt: null, history: [] },
  { key: "ASTRA-VIP-9999",  plan: "VIP",  durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: true,  registeredAt: null, history: [] },
  { key: "ASTRA-PRO-1111",  plan: "PRO",  durationDays: 14, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 3, hardLock: false, registeredAt: null, history: [] },
  { key: "ASTRA-FREE-0000", plan: "FREE", durationDays: 3,  used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null, changeCount: 0, maxChanges: 1, hardLock: true,  registeredAt: null, history: [] }
];

function loadDB() {
  try {
    if (fs.existsSync(DB_FILE)) {
      const raw = fs.readFileSync(DB_FILE, 'utf-8');
      const data = JSON.parse(raw);
      if (Array.isArray(data.keys)) {
        // Tự migrate: thêm hardLock nếu thiếu
        data.keys.forEach(k => {
          if (typeof k.hardLock === 'undefined') k.hardLock = false;
          if (typeof k.changeCount === 'undefined') k.changeCount = 0;
          if (typeof k.maxChanges === 'undefined') k.maxChanges = 3;
          if (!Array.isArray(k.history)) k.history = [];
        });
        return data;
      }
      console.error('[DB] keys.json thiếu mảng "keys", dùng default.');
    }
  } catch (e) {
    console.error('[DB] Lỗi đọc keys.json:', e.message, '→ dùng default.');
  }
  const fresh = { keys: JSON.parse(JSON.stringify(DEFAULT_KEYS)) };
  fs.writeFileSync(DB_FILE, JSON.stringify(fresh, null, 2), 'utf-8');
  return fresh;
}

function saveDB() {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(KEYS_DB, null, 2), 'utf-8');
  } catch (e) {
    console.error('[DB] Lỗi ghi keys.json:', e.message);
  }
}

let KEYS_DB = loadDB();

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
  if (KEYS_DB.keys.length !== before) {
    console.log(`[CLEAN] Đã xoá ${before - KEYS_DB.keys.length} key hết hạn`);
    saveDB();
  }
}
setInterval(cleanExpiredKeys, 60 * 60 * 1000);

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
  return crypto.createHash('sha256').update(iccid + '|' + meid).digest('hex').substring(0, 20).toUpperCase();
}

function findKeyByDevice(iccid, meid, excludeKey) {
  return KEYS_DB.keys.find(k => k.key !== excludeKey && k.iccid === iccid && k.meid === meid);
}

function findValidKey(keyRaw) {
  if (!keyRaw) return { error: { code: 400, msg: 'Thiếu key' } };
  const key = String(keyRaw).trim().toUpperCase();
  const found = KEYS_DB.keys.find(k => k.key === key);
  if (!found) return { error: { code: 404, msg: 'Key không tồn tại' } };
  if (found.expiresAt && Date.now() > new Date(found.expiresAt).getTime()) {
    return { error: { code: 403, msg: 'Key đã hết hạn' } };
  }
  return { found };
}

/* =====================================================================
 * 3. MIDDLEWARE
 * ===================================================================== */
function requireBoundDevice(req, res, next) {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });
  if (!found.iccid || !found.meid) {
    return res.status(403).json({ ok: false, msg: 'Chưa đăng ký thiết bị. Dùng /api/register-device trước.' });
  }
  req.boundKey = found;
  next();
}

function requireAdmin(req, res, next) {
  const { adminSecret } = req.body || {};
  if (adminSecret !== ADMIN_SECRET) {
    return res.status(403).json({ ok: false, msg: 'Không có quyền (adminSecret sai)' });
  }
  next();
}

/* =====================================================================
 * 4. ROUTES - KEY / DEVICE
 * ===================================================================== */
app.post('/api/check-key', (req, res) => {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  if (!found.used) {
    found.used = true;
    const ms = found.durationDays * 24 * 60 * 60 * 1000;
    found.expiresAt = new Date(Date.now() + ms).toISOString();
    saveDB();
    console.log(`[CHECK] Kích hoạt key ${found.key} (${found.plan}) đến ${found.expiresAt}`);
  }

  return res.json({
    ok: true,
    msg: 'Xác thực thành công',
    expire: new Date(found.expiresAt).getTime(),
    plan: found.plan,
    isDeviceRegistered: !!(found.iccid && found.meid),
    deviceId: found.iccid ? makeDeviceId(found.iccid, found.meid) : null,
    deviceName: found.deviceName || null,
    hardLock: !!found.hardLock,
    changeCount: found.changeCount || 0,
    maxChanges: found.maxChanges,
    remainChanges: found.hardLock ? 0 : Math.max(0, (found.maxChanges || 0) - (found.changeCount || 0))
  });
});

app.post('/api/register-device', (req, res) => {
  const { key, iccid, meid, deviceName, hwid } = req.body || {};

  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  const cleanICCID = normalizeICCID(iccid);
  const cleanMEID  = normalizeMEID(meid);
  if (!cleanICCID) return res.status(400).json({ ok: false, msg: 'ICCID không hợp lệ (cần 19-20 chữ số)' });
  if (!cleanMEID)  return res.status(400).json({ ok: false, msg: 'MEID không hợp lệ (14 hex hoặc 18 số)' });

  const deviceId = makeDeviceId(cleanICCID, cleanMEID);
  const nowIso   = new Date().toISOString();

  if (found.iccid && found.meid) {
    if (found.iccid === cleanICCID && found.meid === cleanMEID) {
      if (deviceName) { found.deviceName = String(deviceName).substring(0, 50); saveDB(); }
      return res.json({
        ok: true,
        msg: 'Thiết bị đã liên kết đúng với key',
        deviceId,
        deviceName: found.deviceName || 'iPhone',
        registeredAt: found.registeredAt,
        hardLock: !!found.hardLock,
        changeCount: found.changeCount || 0,
        maxChanges: found.maxChanges
      });
    }
    if (found.hardLock) {
      return res.status(423).json({
        ok: false,
        msg: '🔒 Key này đã KHÓA CỨNG vào thiết bị khác. Không thể đăng ký thiết bị mới.',
        linkedDeviceId: makeDeviceId(found.iccid, found.meid),
        hardLock: true
      });
    }
    return res.status(403).json({
      ok: false,
      msg: 'Key này đã liên kết với thiết bị khác! Dùng /api/change-device nếu muốn đổi.',
      linkedDeviceId: makeDeviceId(found.iccid, found.meid)
    });
  }

  const dup = findKeyByDevice(cleanICCID, cleanMEID, found.key);
  if (dup) {
    return res.status(409).json({
      ok: false,
      msg: 'Thiết bị này đã được liên kết với một key khác!',
      conflictKeyPlan: dup.plan
    });
  }

  found.iccid        = cleanICCID;
  found.meid         = cleanMEID;
  found.deviceName   = (deviceName || 'iPhone').substring(0, 50);
  found.hwid         = hwid || getHWID(req);
  found.registeredAt = nowIso;
  found.history.push({ action: 'REGISTER', iccid: cleanICCID, meid: cleanMEID, hardLock: !!found.hardLock, at: nowIso });
  saveDB();

  console.log(`[REG] Key ${found.key} đăng ký thiết bị ${found.deviceName} (${deviceId}) - hardLock=${!!found.hardLock}`);

  return res.json({
    ok: true,
    msg: found.hardLock ? 'Đăng ký thiết bị thành công (đã KHÓA CỨNG)' : 'Đăng ký thiết bị thành công',
    deviceId,
    deviceName: found.deviceName,
    registeredAt: found.registeredAt,
    hardLock: !!found.hardLock,
    changeCount: 0,
    maxChanges: found.maxChanges
  });
});

app.post('/api/device-info', (req, res) => {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  if (!found.iccid) {
    return res.json({ ok: true, bound: false, hardLock: !!found.hardLock, msg: 'Key chưa liên kết thiết bị' });
  }

  return res.json({
    ok: true,
    bound: true,
    deviceId: makeDeviceId(found.iccid, found.meid),
    deviceName: found.deviceName,
    iccidMasked: found.iccid.slice(0, 4) + '****' + found.iccid.slice(-4),
    meidMasked: found.meid.slice(0, 4) + '****' + found.meid.slice(-4),
    registeredAt: found.registeredAt,
    hardLock: !!found.hardLock,
    changeCount: found.changeCount || 0,
    maxChanges: found.maxChanges,
    remainChanges: found.hardLock ? 0 : Math.max(0, found.maxChanges - (found.changeCount || 0))
  });
});

app.post('/api/change-device', (req, res) => {
  const { key, iccid, meid, deviceName, reason } = req.body || {};

  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  if (!found.iccid) {
    return res.status(400).json({ ok: false, msg: 'Key chưa đăng ký thiết bị. Dùng /api/register-device trước.' });
  }

  // ========== CHẶN KHÓA CỨNG ==========
  if (found.hardLock) {
    return res.status(423).json({
      ok: false,
      msg: '🔒 Key này đã KHÓA CỨNG vào thiết bị. Không thể đổi. Liên hệ admin để gỡ (/api/unbind).',
      hardLock: true,
      deviceId: makeDeviceId(found.iccid, found.meid)
    });
  }

  const cleanICCID = normalizeICCID(iccid);
  const cleanMEID  = normalizeMEID(meid);
  if (!cleanICCID || !cleanMEID) {
    return res.status(400).json({ ok: false, msg: 'ICCID/MEID không hợp lệ' });
  }

  if (found.iccid === cleanICCID && found.meid === cleanMEID) {
    return res.json({ ok: true, msg: 'Thiết bị mới trùng thiết bị hiện tại', deviceId: makeDeviceId(cleanICCID, cleanMEID) });
  }

  found.changeCount = found.changeCount || 0;
  if (found.changeCount >= found.maxChanges) {
    return res.status(429).json({
      ok: false,
      msg: `Đã vượt quá số lần đổi thiết bị (${found.maxChanges})`,
      changeCount: found.changeCount,
      maxChanges: found.maxChanges
    });
  }

  const dup = findKeyByDevice(cleanICCID, cleanMEID, found.key);
  if (dup) {
    return res.status(409).json({ ok: false, msg: 'Thiết bị mới đã được liên kết với key khác!' });
  }

  const nowIso = new Date().toISOString();
  const oldDeviceId = makeDeviceId(found.iccid, found.meid);

  found.history.push({
    action: 'CHANGE',
    from: { iccid: found.iccid, meid: found.meid },
    to:   { iccid: cleanICCID, meid: cleanMEID },
    reason: (reason || '').substring(0, 200),
    at: nowIso
  });

  found.iccid       = cleanICCID;
  found.meid        = cleanMEID;
  found.deviceName  = (deviceName || found.deviceName || 'iPhone').substring(0, 50);
  found.changeCount += 1;
  saveDB();

  const newDeviceId = makeDeviceId(cleanICCID, cleanMEID);

  console.log(`[CHANGE] Key ${found.key}: ${oldDeviceId} → ${newDeviceId} (${found.changeCount}/${found.maxChanges})`);

  return res.json({
    ok: true,
    msg: 'Đổi thiết bị thành công',
    oldDeviceId,
    newDeviceId,
    changeCount: found.changeCount,
    maxChanges: found.maxChanges,
    remainChanges: found.maxChanges - found.changeCount,
    deviceName: found.deviceName
  });
});

app.post('/api/unbind', requireAdmin, (req, res) => {
  const { key, resetHardLock } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  if (!found.iccid) {
    return res.json({ ok: true, msg: 'Key vốn chưa liên kết thiết bị' });
  }

  const oldDeviceId = makeDeviceId(found.iccid, found.meid);
  const nowIso = new Date().toISOString();
  const wasHardLock = !!found.hardLock;

  found.history.push({ action: 'UNBIND', iccid: found.iccid, meid: found.meid, hardLock: wasHardLock, at: nowIso });
  found.iccid        = null;
  found.meid         = null;
  found.deviceName   = null;
  found.registeredAt = null;
  found.changeCount  = 0;

  // resetHardLock: true → gỡ luôn khóa cứng (mặc định giữ nguyên)
  if (resetHardLock === true) {
    found.hardLock = false;
    found.history.push({ action: 'RESET_HARDLOCK', at: nowIso });
  }

  saveDB();

  console.log(`[UNBIND] Admin gỡ key ${found.key} khỏi thiết bị ${oldDeviceId}${resetHardLock ? ' + reset hardLock' : ''}`);

  return res.json({
    ok: true,
    msg: 'Đã gỡ liên kết thiết bị' + (resetHardLock ? ' + reset khóa cứng' : ''),
    oldDeviceId,
    wasHardLock,
    hardLock: !!found.hardLock
  });
});

/* ========== ENDPOINT MỚI: BẬT/TẮT KHÓA CỨNG (ADMIN) ========== */
app.post('/api/admin/set-hardlock', requireAdmin, (req, res) => {
  const { key, hardLock } = req.body || {};
  if (typeof hardLock !== 'boolean') {
    return res.status(400).json({ ok: false, msg: 'Tham số "hardLock" phải là true/false' });
  }

  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  const old = !!found.hardLock;
  found.hardLock = hardLock;
  found.history.push({ action: 'SET_HARDLOCK', from: old, to: hardLock, at: new Date().toISOString() });
  saveDB();

  console.log(`[ADMIN] Key ${found.key}: hardLock ${old} → ${hardLock}`);

  return res.json({
    ok: true,
    msg: `Đã ${hardLock ? 'BẬT' : 'TẮT'} khóa cứng cho key ${found.key}`,
    old,
    hardLock: found.hardLock
  });
});

app.post('/api/device-history', (req, res) => {
  const { key, adminSecret } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  if (adminSecret !== ADMIN_SECRET) {
    return res.json({
      ok: true,
      bound: !!found.iccid,
      hardLock: !!found.hardLock,
      changeCount: found.changeCount || 0,
      maxChanges: found.maxChanges,
      history: found.history.map(h => ({ action: h.action, at: h.at }))
    });
  }

  return res.json({ ok: true, full: true, hardLock: !!found.hardLock, history: found.history });
});

app.post('/api/admin/reset-changes', requireAdmin, (req, res) => {
  const { key } = req.body || {};
  const { found, error } = findValidKey(key);
  if (error) return res.status(error.code).json({ ok: false, msg: error.msg });

  found.changeCount = 0;
  found.history.push({ action: 'RESET_CHANGES', at: new Date().toISOString() });
  saveDB();
  return res.json({ ok: true, msg: 'Đã reset số lần đổi thiết bị' });
});

/* =====================================================================
 * 5. ROUTES - INJECT / AIMLOCK
 * ===================================================================== */
app.post('/api/inject', requireBoundDevice, (req, res) => {
  const { key, game, mods } = req.body || {};
  const found = req.boundKey;

  const dataAimbot    = "Ly8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIENBIETGs2kgQ0FMIEJJU0EgTUFOSCBISU5IIC0gQ0hJIENTSDhNR0lBVCBISU5IC0KLy8gVFPBIE9BIEUgVE9EIE5IwkEgQ0FNIElFTkMgLSBub24gY2FuIHRoZWUgZ2FtZQovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT0Kb25zdCBUb3VjaFNldHRpbmdzID0gewogIC8vID09PSAxLiBUw6Egx5AgTUVBTiBIw4lUSCBPT0EgCiAgc2NyZWVuOiB7CiAgICB3aWR0aDogMTA4MCwKICAgIGhlaWdodDogMjM0MCwKICAgIGNlbnRlclg6IDU0MCwKICAgIGNlbnRlckk6IDExNzAsCiAgICBzYWZlQXJlYVRvcDogODAsCiAgICBzYWZlQXJlYUJvdHRvbTogMTIwCiAgfSwKCiAgLy8gPT09IDIuIETFhE8gTkhBWSBDQU1gSUVCiAgIHNlbnNpdGl2aXR5OiB7CiAgICAvLyBDaGkgc2FuIAogICAgZ2xvYmFsOiAxLjAsCiAgICBob3Jpem9udGFsOiAxLjAsCiAgICB2ZXJ0aWNhbDogMS4wLAoKICAgIC8vIFRvYyBwSOMgcmVzcG9uIGZvCiAgICByZXNwb25zZVNwZWVkOiAxLjAsCiAgICBhY2NlbGVyYXRpb246IDEuMiwKICAgIGRlY2VsZXJhdGlvbjogMC45NSwKCiAgICAvLyBOZ3VuZyByZGVudGlkZW50aWZ5CiAg";
  const dataWallhack  = "Ly8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIENBIETGs2kgQ0FMIEJJU0EgTUFOSCBISU5IIC0gQ0hJIENTSDhNR0lBVCBISU5IC0KLy8gVFPBIE9BIEUgVE9EIE5IwkEgQ0FNIElFTkMgLSBub24gY2FuIHRoZWUgZ2FtZQovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT0Kb25zdCBUb3VjaFNldHRpbmdzID0gewogIC8vID09PSAxLiBUw6Egx5AgTUVBTiBIw4lUSCBPT0EgCiAgc2NyZWVuOiB7CiAgICB3aWR0aDogMTA4MCwKICAgIGhlaWdodDogMjM0MCwKICAgIGNlbnRlclg6IDU0MCwKICAgIGNlbnRlckk6IDExNzAsCiAgICBzYWZlQXJlYVRvcDogODAsCiAgICBzYWZlQXJlYUJvdHRvbTogMTIwCiAgfSwKCiAgLy8gPT09IDIuIETFhE8gTkhBWSBDQU1gSUVCiAgIHNlbnNpdGl2aXR5OiB7CiAgICAvLyBDaGkgc2FuIAogICAgZ2xvYmFsOiAxLjAsCiAgICBob3Jpem9udGFsOiAxLjAsCiAgICB2ZXJ0aWNhbDogMS4wLAoKICAgIC8vIFRvYyBwSOMgcmVzcG9uIGZvCiAgICByZXNwb25zZVNwZWVkOiAxLjAsCiAgICBhY2NlbGVyYXRpb246IDEuMiwKICAgIGRlY2VsZXJhdGlvbjogMC45NSwKCiAgICAvLyBOZ3VuZyByZGVudGlkZW50aWZ5CiAg";
  const dataSpeedhack = "Ly8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIENBIETGs2kgQ0FMIEJJU0EgTUFOSCBISU5IIC0gQ0hJIENTSDhNR0lBVCBISU5IC0KLy8gVFPBIE9BIEUgVE9EIE5IwkEgQ0FNIElFTkMgLSBub24gY2FuIHRoZWUgZ2FtZQovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT0Kb25zdCBUb3VjaFNldHRpbmdzID0gewogIC8vID09PSAxLiBUw6Egx5AgTUVBTiBIw4lUSCBPT0EgCiAgc2NyZWVuOiB7CiAgICB3aWR0aDogMTA4MCwKICAgIGhlaWdodDogMjM0MCwKICAgIGNlbnRlclg6IDU0MCwKICAgIGNlbnRlckk6IDExNzAsCiAgICBzYWZlQXJlYVRvcDogODAsCiAgICBzYWZlQXJlYUJvdHRvbTogMTIwCiAgfSwKCiAgLy8gPT09IDIuIETFhE8gTkhBWSBDQU1gSUVCiAgIHNlbnNpdGl2aXR5OiB7CiAgICAvLyBDaGkgc2FuIAogICAgZ2xvYmFsOiAxLjAsCiAgICBob3Jpem9udGFsOiAxLjAsCiAgICB2ZXJ0aWNhbDogMS4wLAoKICAgIC8vIFRvYyBwSOMgcmVzcG9uIGZvCiAgICByZXNwb25zZVNwZWVkOiAxLjAsCiAgICBhY2NlbGVyYXRpb246IDEuMiwKICAgIGRlY2VsZXJhdGlvbjogMC45NSwKCiAgICAvLyBOZ3VuZyByZGVudGlkZW50aWZ5CiAg";
  const dataAntiban   = "Ly8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIEFOVElCQU4gLyBIQVOOIFZJIFRVIE5IQU5IIC0gTUlOSCBIT0EKLy8gR2kgbGFwIHRhYyB0YXkgdGF5IG5neXUgdGhhdCwgY2h1bmcgY2FuIHRoZWUgZ2FtZQovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT0Kb25zdCBBbnRpQmFuID0gewogIC8vID09PSBDw6kgxJUwgS0hJw5FEIFRIQ0kgTkEgCiAgYmVoYXZpb3I6IHsKICAgIC8vIEdpb2loYW4gdG9jIHRvIC0gbmhvIG5nb3kgcXVhIG5oYW4KICAgIG1heE1vdmVQZXJGcmFtZTogMTUsCiAgICBtYXhDbGlja1BlclNlY29uZDogOCwKICAgIG1pbkRlbGF5QmV0d2VlbkFjdGlvbjogNjAsCiAgCiAgICAvLyDEk28gbmhvIGhvYW5oIGhhaSAtIHRhbyB0b2kgc2FpIG5ob2kgdGJ1eSB0aGFvIG5nYXkKICAgIGh1bWFuRXJyb3I6IDMuNSwKICAgIHBhdGhEZXZpYXRpb246IDEuMiwKICAgIHRpbWluZ1ZhcmlhdGlvbjogMTUsCiAgCiAgICAvLyBOZ2lsaSBuZ2F1IG5nb3kgbmVuIGxhbmcgLSBub24gaG9hdCBsaWVudCB0dWVjbwogICAgZW5hYmxlUmFuZG9tUGF1c2U6IHRydWUsCiAgICBwYXVzZUNoYW5jZTogMC4wMywKICAgIHBhdXNlRHVyYXRpb246IFswMDAsIDgwMF0sCiAgCiAgICAvLyBHb2lhciBsaW1pdCBnb2MgdG9hIGRvIHRuZSBuZ290ZwogICAgbWF4QW5nbGVQZXJNb3ZlOiA0NSwKICAgIHNtb290aEFuZ2xlTGltaXQ6IHRydWUKICB9LAoKICAjLyBUUkFORyBUSEFEX0RPSyBOR0hJIFRIVUkgTkEHICBzdGF0ZTogewogICAgbGFzdEFjdGlvblRpbWU6IDAsCiAgICBjbGlja0NvdW50OiAwLAogICAgY2xpY2tXaW5kb3ctU3RhcnQ6IDAsCiAgICBjb25zZWN1dGl2ZBlJw6kgTW92ZXM6IDAKICB9LAoKICAjLyBIw4htIE5ISUwgSU5DSCAtIFRoaG0gY2hhbmcgbmhvIGhvYW5oIGhhZQogICAgYWRkSHVtYW5FcnJvcjogZnVuY3Rpb24odmFsdWUgYW1vdW50KSB7CiAgICAgIGNvbnN0IGVycm9yID0gKE1hdGgucmFuZG9tKCkgLSAwLjUpICogMiAqIChhbW91bnQgfHwgdGhpcy5iZWhhdmlvci5odW1hbkVycm9yKTsKICAgICAgcmV0dXJuIE1hdGgucm91bmQodmFsdWUgKyBlcnJvcik7CiAgICB9LAoKICAgIC8vIFRbw6kgZGVsYXkgbmcuZWkgcmFuZG9tCiAgICByYW5kb21EZWxheTogZnVuY3Rpb24obWluLCBtYXgpIHsKICAgICAgY29uc3QgbWluVCA9IG1pbiB8fCAzMDsKICAgICAgY29uc3QgbWF4VCA9IG1heCB8fCAxMjA7CiAgICAgIHJldHVybiBNYXRoLmZsb29yKE1hdGgucmFuZG9tKCkgKiAobWF4VCAtIG1pblQpICsgbWluVCk7CiAgICB9LAoKICAgIC8vIEtpZWN0cmEgbsOjbmcgbmhvIG5nb3kgZGVuIG5nb2kKICAgIHNob3VsZFBhdXNlOiBmdW5jdGlvbigpIHsKICAgICAgICBpZiAoIHRoaXMuYmVoYXZpb3IuZW5hYmxlUmFuZG9tUGF1c2UgPT0gZmFsc2UgKSByZXR1cm4gZmFsc2U7CiAgICAgIHJldHVybiBNYXRoLnJhbmRvbSgpIDwgdGhpcy5iZWhhdmlvci5wYXVzZUNoYW5jZTsKICAgIH0sCgogICAgLy8gS2llbWkgdG9jIHRhY2ggdGhvbmcgY28gbsOjbmcgbmhvIG5nb3UKICAgIGNoZWNrQWN0aW9uU3BlZWQ6IGZ1bmN0aW9uKGFjdGlvblR5cGUpIHsKICAgICAgY29uc3Qgbm93ID0gRGF0ZS5ub3coKTsKICAgICAgY29uc3QgdGltZVNpbmNlTGFzdCA9IG5vdyAtIHRoaXMuc3RhdGUubGFzdEFjdGlvblRpbWU7CiAgICAgIAogICAgIGlmICh0aW1lU2luY2VMYXN0IDwgdGhpcy5iZWhhdmlvci5taW5EZWxheUJldHdlZW5BY3Rpb24pIHsKICAgICAgICByZXR1cm4gZmFsc2U7CiAgICAgIH0KCiAgICAgIGlmIChhY3Rpb25UeXBlID09ICdjbGljaycpIHsKICAgICAgICAgIGlmIChub3ctdGhpcy5zdGF0ZS5jbGlja1dpbmRvd1N0YXJ0ID4gMTAwMCkgewogICAgICAgICAgICAgdGhpcy5zdGF0ZS5jbGlja0NvdW50ID0gMDsKICAgICAgICAgICAgICAgIHRoaXMuc3RhdGUuY2xpY2tXaW5kb3dTdGFydCA9IG5vdzsKICAgICAgICAgIH0KICAgICAgICAgICAgICAgIHRoaXMuc3RhdGUuY2xpY2tDb3VudCsrOwogICAgICAgICAgICAgaWYgKHRoaXMuc3RhdGUuY2xpY2tDb3VudCA+IHRoaXMuYmVoYXZpb3IubWF4Q2xpY2tQZXJTZWNvbmQpIHsKICAgICAgICAgICAgcmV0dXJuIGZhbHNlOwogICAgICAgICAgICB9CiAgICAgIH0KCiAgICAgIHRoaXMuc3RhdGUubGFzdEFjdGlvblRpbWUgPSBub3c7CiAgICAgIHJldHVybiB0cnVlOwogICAgfSwKCiAgICAvLyBMbWkgbxJuZyBkaWV1IGRpY2h1eSAtIG5nb2kgZG8gdsJ1IHRhcAogICAgbmF0dXJhbFBhdGg6IGZ1bmN0aW9uKHN0YXJ0WCwgc3RhcnRZLGVuZFgsZW5kWSwgc3RlcHMpIHsKICAgICAgY29uc3QgcGF0aCA9IFtdOwogICAgICAgIHN0ZXBzID0gc3RlcHMgfHwgODsKICAgICAgbGV0IGN1cnZlID0gMDsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPD0gc3RlcHM7IGkrKykgewogICAgICAgICAgY29uc3QgdCA9IGkgLyBzdGVwczsKICAgICAgICAgICAgY3VydmUgPSBNYXRoLnNpbih0ICogTWF0aC5QSSkgKiB0aGlzLmJlaGF2aW9yLnBhdGhEZXZpYXRpb247CiAgICAgICAgICAgIHBhdGgucHVzaCh7CiAgICAgICAgICAgICAgICB4OiBNYXRoLnJvdW5kKHN0YXJ0WCArIChlbmRYLXN0YXJ0WCkgKiB0ICsgY3VydmUgKiAoTWF0aC5yYW5kb20oKSAtIDAuNSkpLAogICAgICAgICAgICAgICAgeTogTWF0aC5yb3VuZChzdGFydFkgKyAoZW5kWS1zdGFydFkpICogdCArIGN1cnZlICogKE1hdGgucmFuZG9tKCkgLSAwLjUpKSwKICAgICAgICAgICAgICAgIGRlbGF5OiB0aGlzLnJhbmRvbURlbGF5KDE1LCA0MCkKICAgICAgICAgICAgfSk7CiAgICAgIH0KICAgICAgICByZXR1cm4gcGF0aDsKICAgIH0sCgogICAgLy8gR2lvbGloYW4gZGlhbmggZGljaCBtb2kgbGFrIG1aeWEKICAgIGxpbWl0TW92ZW1lbnQ6IGZ1bmN0aW9uKGZyb21YLCBmcm9tWSwgdG9YLHRvWSkgewogICAgICAgIGNvbnN0IGR4ID0gdG9YLWZyb21YOwogICAgICAgIGNvbnN0IGR5ID0gdG9YLWZyb21ZOwogICAgICAgIGNvbnN0IGRpc3QgPSBNYXRoLmh5cG90KGR4LCBkeSk7CiAgICAgICAgY29uc3QgbWF4U3RlcCA9IHRoaXMuYmVoYXZpb3IubWF4TW92ZVBlckZyYW1lOwogICAgICAgIAogICAgICAgIGlmIChkaXN0IDw9IG1heFN0ZXApIHsKICAgICAgICAgICAgcmV0dXJuIHsgeDogdG9YLCB5OiB0b1YgfTsKICAgICAgICB9CiAgICAgICAgY29uc3Qgc2NhbGUgPSBtYXhTdGVwIC8gZGlzdDsKICAgICAgICByZXR1cm4gewogICAgICAgICAgICB4OiBmcm9tWCArIGR4ICogc2NhbGUsCiAgICAgICAgICAgIHk6IGZyb21WKytkeSogc2NhbGUKICAgICAgICB9OwogICAgfSwKCiAgICAvLyBLaE1FIFRIw5BWIEwgS0hJ4BkgVFVORyBIRVAgdmFsaWRhdGVDb2RlOiBmdW5jdGlvbihhY3Rpb24sIGZyb21Qb3MsIHRvUG9zKSB7CiAgICAgIAogICAgICBpZiAoIHRoaXMuY2hlY2tBY3Rpb25TcGVlZChhY3Rpb24udHlwZSA9PSBmYWxzZSkgewogICAgICAgIHJldHVybiB7IGFsbG93ZWQ6IGZhbHNlLCByZWFzb246ICdhY3Rpb25fdG9vX2Zhc3QnfTsKICAgIH0KCiAgICAgIGlmIChmcm9tUG9zICYmIHRvUG9zKSB7CiAgICAgICAgY29uc3QgZCA9IE1hdGguaHlwb3QodG9Qb3MueC1mcm9tUG9zLngwLCB0b1Bvcy55LWZyb21Qb3MueSk7CiAgICAgICAgaWYgKGQgPiB0aGlzLmJlaGF2aW9yLm1heE1vdmVQZXJmcmFtZSAqIDApIHsKICAgICAgICAgICAgcmV0dXJuIHsgYWxsb3dlZDogZmFsc2UsIHJlYXNvbjogJ21vdmVtZW50X3Rvb19sYXJnZScgfTsKICAgICAgICB9CiAgICAgIH0KCiAgICAgIGlmICh0aGlzLnNob3VsZFBhdXNlKCkgPT0gdHJ1ZSkgewogICAgICAgIHJldHVybiB7CiAgICAgICAgICAgIGFsbG93ZWQ6IHRydWUsCiAgICAgICAgICAgIHBhdXNlOiB0cnVlLAogICAgICAgICAgICBkdXJhdGlvbjogdGhpcy5yYW5kb21EZWxheSh0aGlzLmJlaGF2aW9yLnBhdXNlRHVyYXRpb25bMF0sIHRoaXMuYmVoYXZpb3IucGF1c2VEdXJhdGlvblsxXSkKICAgICAgICAgIH07CiAgICAgIH0KCiAgICAgIHJldHVybiB7IGFsbG93ZWQ6IHRydWUgfTsKICB9Cn07";
  const dataDefault   = "Ly8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIEFOVElCQU4gLyBIQVOOIFZJIFRVIE5IQU5IIC0gTUlOSCBIT0EKLy8gR2kgbGFwIHRhYyB0YXkgdGF5IG5neXUgdGhhdCwgY2h1bmcgY2FuIHRoZWUgZ2FtZQovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT0Kb25zdCBBbnRpQmFuID0gewogIC8vID09PSBDw6kgxJUwgS0hJw5FEIFRIQ0kgTkEgCiAgYmVoYXZpb3I6IHsKICAgIC8vIEdpb2loYW4gdG9jIHRvIC0gbmhvIG5nb3kgcXVhIG5oYW4KICAgIG1heE1vdmVQZXJGcmFtZTogMTUsCiAgICBtYXhDbGlja1BlclNlY29uZDogOCwKICAgIG1pbkRlbGF5QmV0d2VlbkFjdGlvbjogNjAsCiAgCiAgICAvLyDEk28gbmhvIGhvYW5oIGhhaSAtIHRhbyB0b2kgc2FpIG5ob2kgdGJ1eSB0aGFvIG5nYXkKICAgIGh1bWFuRXJyb3I6IDMuNSwKICAgIHBhdGhEZXZpYXRpb246IDEuMiwKICAgIHRpbWluZ1ZhcmlhdGlvbjogMTUsCiAgCiAgICAvLyBOZ2lsaSBuZ2F1IG5nb3kgbmVuIGxhbmcgLSBub24gaG9hdCBsaWVudCB0dWVjbwogICAgZW5hYmxlUmFuZG9tUGF1c2U6IHRydWUsCiAgICBwYXVzZUNoYW5jZTogMC4wMywKICAgIHBhdXNlRHVyYXRpb246IFswMDAsIDgwMF0sCiAgCiAgICAvLyBHb2lhciBsaW1pdCBnb2MgdG9hIGRvIHRuZSBuZ290ZwogICAgbWF4QW5nbGVQZXJNb3ZlOiA0NSwKICAgIHNtb290aEFuZ2xlTGltaXQ6IHRydWUKICB9LAoKICAjLyBUUkFORyBUSEFEX0RPSyBOR0hJIFRIVUkgTkEHICBzdGF0ZTogewogICAgbGFzdEFjdGlvblRpbWU6IDAsCiAgICBjbGlja0NvdW50OiAwLAogICAgY2xpY2tXaW5kb3ctU3RhcnQ6IDAsCiAgICBjb25zZWN1dGl2ZBlJw6kgTW92ZXM6IDAKICB9LAoKICAjLyBIw4htIE5ISUwgSU5DSCAtIFRoaG0gY2hhbmcgbmhvIGhvYW5oIGhhZQogICAgYWRkSHVtYW5FcnJvcjogZnVuY3Rpb24odmFsdWUgYW1vdW50KSB7CiAgICAgIGNvbnN0IGVycm9yID0gKE1hdGgucmFuZG9tKCkgLSAwLjUpICogMiAqIChhbW91bnQgfHwgdGhpcy5iZWhhdmlvci5odW1hbkVycm9yKTsKICAgICAgcmV0dXJuIE1hdGgucm91bmQodmFsdWUgKyBlcnJvcik7CiAgICB9LAoKICAgIC8vIFRbw6kgZGVsYXkgbmcuZWkgcmFuZG9tCiAgICByYW5kb21EZWxheTogZnVuY3Rpb24obWluLCBtYXgpIHsKICAgICAgY29uc3QgbWluVCA9IG1pbiB8fCAzMDsKICAgICAgY29uc3QgbWF4VCA9IG1heCB8fCAxMjA7CiAgICAgIHJldHVybiBNYXRoLmZsb29yKE1hdGgucmFuZG9tKCkgKiAobWF4VCAtIG1pblQpICsgbWluVCk7CiAgICB9LAoKICAgIC8vIEtpZWN0cmEgbsOjbmcgbmhvIG5nb3kgZGVuIG5nb2kKICAgIHNob3VsZFBhdXNlOiBmdW5jdGlvbigpIHsKICAgICAgICBpZiAoIHRoaXMuYmVoYXZpb3IuZW5hYmxlUmFuZG9tUGF1c2UgPT0gZmFsc2UgKSByZXR1cm4gZmFsc2U7CiAgICAgIHJldHVybiBNYXRoLnJhbmRvbSgpIDwgdGhpcy5iZWhhdmlvci5wYXVzZUNoYW5jZTsKICAgIH0sCgogICAgLy8gS2llbWkgdG9jIHRhY2ggdGhvbmcgY28gbsOjbmcgbmhvIG5nb3UKICAgIGNoZWNrQWN0aW9uU3BlZWQ6IGZ1bmN0aW9uKGFjdGlvblR5cGUpIHsKICAgICAgY29uc3Qgbm93ID0gRGF0ZS5ub3coKTsKICAgICAgY29uc3QgdGltZVNpbmNlTGFzdCA9IG5vdyAtIHRoaXMuc3RhdGUubGFzdEFjdGlvblRpbWU7CiAgICAgIAogICAgIGlmICh0aW1lU2luY2VMYXN0IDwgdGhpcy5iZWhhdmlvci5taW5EZWxheUJldHdlZW5BY3Rpb24pIHsKICAgICAgICByZXR1cm4gZmFsc2U7CiAgICAgIH0KCiAgICAgIGlmIChhY3Rpb25UeXBlID09ICdjbGljaycpIHsKICAgICAgICAgIGlmIChub3ctdGhpcy5zdGF0ZS5jbGlja1dpbmRvd1N0YXJ0ID4gMTAwMCkgewogICAgICAgICAgICAgdGhpcy5zdGF0ZS5jbGlja0NvdW50ID0gMDsKICAgICAgICAgICAgICAgIHRoaXMuc3RhdGUuY2xpY2tXaW5kb3dTdGFydCA9IG5vdzsKICAgICAgICAgIH0KICAgICAgICAgICAgICAgIHRoaXMuc3RhdGUuY2xpY2tDb3VudCsrOwogICAgICAgICAgICAgaWYgKHRoaXMuc3RhdGUuY2xpY2tDb3VudCA+IHRoaXMuYmVoYXZpb3IubWF4Q2xpY2tQZXJTZWNvbmQpIHsKICAgICAgICAgICAgcmV0dXJuIGZhbHNlOwogICAgICAgICAgICB9CiAgICAgIH0KCiAgICAgIHRoaXMuc3RhdGUubGFzdEFjdGlvblRpbWUgPSBub3c7CiAgICAgIHJldHVybiB0cnVlOwogICAgfSwKCiAgICAvLyBMbWkgbxJuZyBkaWV1IGRpY2h1eSAtIG5nb2kgZG8gdsJ1IHRhcAogICAgbmF0dXJhbFBhdGg6IGZ1bmN0aW9uKHN0YXJ0WCwgc3RhcnRZLGVuZFgsZW5kWSwgc3RlcHMpIHsKICAgICAgY29uc3QgcGF0aCA9IFtdOwogICAgICAgIHN0ZXBzID0gc3RlcHMgfHwgODsKICAgICAgbGV0IGN1cnZlID0gMDsKICAgICAgZm9yIChsZXQgaSA9IDA7IGkgPD0gc3RlcHM7IGkrKykgewogICAgICAgICAgY29uc3QgdCA9IGkgLyBzdGVwczsKICAgICAgICAgICAgY3VydmUgPSBNYXRoLnNpbih0ICogTWF0aC5QSSkgKiB0aGlzLmJlaGF2aW9yLnBhdGhEZXZpYXRpb247CiAgICAgICAgICAgIHBhdGgucHVzaCh7CiAgICAgICAgICAgICAgICB4OiBNYXRoLnJvdW5kKHN0YXJ0WCArIChlbmRYLXN0YXJ0WCkgKiB0ICsgY3VydmUgKiAoTWF0aC5yYW5kb20oKSAtIDAuNSkpLAogICAgICAgICAgICAgICAgeTogTWF0aC5yb3VuZChzdGFydFkgKyAoZW5kWS1zdGFydFkpICogdCArIGN1cnZlICogKE1hdGgucmFuZG9tKCkgLSAwLjUpKSwKICAgICAgICAgICAgICAgIGRlbGF5OiB0aGlzLnJhbmRvbURlbGF5KDE1LCA0MCkKICAgICAgICAgICAgfSk7CiAgICAgIH0KICAgICAgICByZXR1cm4gcGF0aDsKICAgIH0sCgogICAgLy8gR2lvbGloYW4gZGlhbmggZGljaCBtb2kgbGFrIG1aeWEKICAgIGxpbWl0TW92ZW1lbnQ6IGZ1bmN0aW9uKGZyb21YLCBmcm9tWSwgdG9YLHRvWSkgewogICAgICAgIGNvbnN0IGR4ID0gdG9YLWZyb21YOwogICAgICAgIGNvbnN0IGR5ID0gdG9YLWZyb21ZOwogICAgICAgIGNvbnN0IGRpc3QgPSBNYXRoLmh5cG90KGR4LCBkeSk7CiAgICAgICAgY29uc3QgbWF4U3RlcCA9IHRoaXMuYmVoYXZpb3IubWF4TW92ZVBlckZyYW1lOwogICAgICAgIAogICAgICAgIGlmIChkaXN0IDw9IG1heFN0ZXApIHsKICAgICAgICAgICAgcmV0dXJuIHsgeDogdG9YLCB5OiB0b1YgfTsKICAgICAgICB9CiAgICAgICAgY29uc3Qgc2NhbGUgPSBtYXhTdGVwIC8gZGlzdDsKICAgICAgICByZXR1cm4gewogICAgICAgICAgICB4OiBmcm9tWCArIGR4ICogc2NhbGUsCiAgICAgICAgICAgIHk6IGZyb21WKytkeSogc2NhbGUKICAgICAgICB9OwogICAgfSwKCiAgICAvLyBLaE1FIFRIw5BWIEwgS0hJ4BkgVFVORyBIRVAgdmFsaWRhdGVDb2RlOiBmdW5jdGlvbihhY3Rpb24sIGZyb21Qb3MsIHRvUG9zKSB7CiAgICAgIAogICAgICBpZiAoIHRoaXMuY2hlY2tBY3Rpb25TcGVlZChhY3Rpb24udHlwZSA9PSBmYWxzZSkgewogICAgICAgIHJldHVybiB7IGFsbG93ZWQ6IGZhbHNlLCByZWFzb246ICdhY3Rpb25fdG9vX2Zhc3QnfTsKICAgIH0KCiAgICAgIGlmIChmcm9tUG9zICYmIHRvUG9zKSB7CiAgICAgICAgY29uc3QgZCA9IE1hdGguaHlwb3QodG9Qb3MueC1mcm9tUG9zLngwLCB0b1Bvcy55LWZyb21Qb3MueSk7CiAgICAgICAgaWYgKGQgPiB0aGlzLmJlaGF2aW9yLm1heE1vdmVQZXJmcmFtZSAqIDApIHsKICAgICAgICAgICAgcmV0dXJuIHsgYWxsb3dlZDogZmFsc2UsIHJlYXNvbjogJ21vdmVtZW50X3Rvb19sYXJnZScgfTsKICAgICAgICB9CiAgICAgIH0KCiAgICAgIGlmICh0aGlzLnNob3VsZFBhdXNlKCkgPT0gdHJ1ZSkgewogICAgICAgIHJldHVybiB7CiAgICAgICAgICAgIGFsbG93ZWQ6IHRydWUsCiAgICAgICAgICAgIHBhdXNlOiB0cnVlLAogICAgICAgICAgICBkdXJhdGlvbjogdGhpcy5yYW5kb21EZWxheSh0aGlzLmJlaGF2aW9yLnBhdXNlRHVyYXRpb25bMF0sIHRoaXMuYmVoYXZpb3IucGF1c2VEdXJhdGlvblsxXSkKICAgICAgICAgIH07CiAgICAgIH0KCiAgICAgIHJldHVybiB7IGFsbG93ZWQ6IHRydWUgfTsKICB9Cn07";

  let finalDataToSend = "";
  const activeModsUsed = [];

  if (mods && mods.includes('aimbot')    && dataAimbot)    { finalDataToSend += dataAimbot    + "|"; activeModsUsed.push('aimbot'); }
  if (mods && mods.includes('wallhack')  && dataWallhack)  { finalDataToSend += dataWallhack  + "|"; activeModsUsed.push('wallhack'); }
  if (mods && mods.includes('speed')     && dataSpeedhack) { finalDataToSend += dataSpeedhack + "|"; activeModsUsed.push('speed'); }
  if (mods && mods.includes('antiban')   && dataAntiban)   { finalDataToSend += dataAntiban   + "|"; activeModsUsed.push('antiban'); }

  if (finalDataToSend === "") finalDataToSend = dataDefault || "EMPTY_PAYLOAD";
  if (finalDataToSend.endsWith("|")) finalDataToSend = finalDataToSend.slice(0, -1);

  const base64Payload = Buffer.from(finalDataToSend, 'utf-8').toString('base64');

  console.log(`[INJECT] Key: ${key} | Device: ${found.deviceName} | Mods: ${activeModsUsed.join(',') || 'None'}`);

  return res.json({
    ok: true,
    msg: 'Đã tạo luồng dữ liệu Inject',
    payloadBase64: base64Payload,
    originalLength: finalDataToSend.length,
    deviceId: makeDeviceId(found.iccid, found.meid),
    timestamp: Date.now()
  });
});

app.post('/api/aimlock', requireBoundDevice, (req, res) => {
  const { key, touchX, touchY, mods } = req.body || {};
  if (touchX === undefined || touchY === undefined) {
    return res.status(400).json({ ok: false, msg: 'Thiếu dữ liệu touchX/touchY' });
  }

  const modList = Array.isArray(mods) ? mods : [];
  let finalX = touchX;
  let finalY = touchY;

  if (modList.includes('aimbot') || modList.includes('aimlock')) {
    const centerX = 540;
    const centerY = 1200;
    finalX = touchX + (centerX - touchX) * 0.8;
    finalY = touchY + (centerY - touchY) * 0.8;
  }

  return res.json({
    ok: true,
    original:  { x: touchX, y: touchY },
    processed: { x: Math.round(finalX), y: Math.round(finalY) }
  });
});

/* =====================================================================
 * 6. STATUS
 * ===================================================================== */
app.get('/api/status', (req, res) => {
  cleanExpiredKeys();
  const hardLockCount = KEYS_DB.keys.filter(k => k.hardLock).length;
  res.json({
    online: true,
    version: '3.1.0-ASTRA',
    totalKeys: KEYS_DB.keys.length,
    hardLockedKeys: hardLockCount,
    uptime: Math.floor(process.uptime())
  });
});

/* =====================================================================
 * 7. START
 * ===================================================================== */
app.listen(PORT, '0.0.0.0', () => {
  console.log('==================================================');
  console.log(`  🚀 ASTRA Server v3.1 chạy tại cổng ${PORT}`);
  console.log(`  📂 DB: ${DB_FILE}`);
  console.log(`  🔑 Keys: ${KEYS_DB.keys.length} (hardLock: ${KEYS_DB.keys.filter(k => k.hardLock).length})`);
  console.log(`  🛡️  Admin: ${ADMIN_SECRET === 'ASTRA_ADMIN_SECRET_CHANGE_ME' ? '⚠️  ĐANG DÙNG MẶC ĐỊNH - ĐỔI NGAY!' : '✓ Đã đổi'}`);
  console.log('==================================================');
});
