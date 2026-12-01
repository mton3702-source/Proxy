const express = require('express');
const crypto = require('crypto');
const cors = require('cors');
const os = require('os');

const app = express();
const PORT = process.env.PORT || 3000;
const KEY_TTL_MS = 14 * 24 * 60 * 60 * 1000; // 14 ngày

app.use(cors());
app.use(express.json());

// DANH SÁCH KEY MỚI TÊN ASTRA
const KEYS_DB = {
  keys: [
    { key: "ASTRA-VIP-8888", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-VIP-9999", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-PRO-1111", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-PRO-2222", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-TEST-0000", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-TEST-1234", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-A1B2-C3D4", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-E5F6-G7H8", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-I9J0-K1L2", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-M3N4-O5P6", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-Q7R8-S9T0", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-U1V2-W3X4", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-Y5Z6-A7B8", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-C9D0-E1F2", used: false, deviceId: null, expiresAt: null },
    { key: "ASTRA-G3H4-I5J6", used: false, deviceId: null, expiresAt: null }
  ]
};

function fingerprint(req) {
  const raw = (req.headers['user-agent'] || '') + (req.ip || '') + (req.headers['accept-language'] || '');
  return crypto.createHash('sha256').update(raw).digest('hex').substring(0, 32);
}

// ==========================================
// API XÁC THỰC KEY (Đã hỗ trợ cả ASTRA)
// ==========================================
app.post('/api/verify-key', (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(400).json({ ok: false, message: 'Thiếu key' });
  
  const found = KEYS_DB.keys.find(k => k.key === key.trim().toUpperCase());
  if (!found) return res.status(404).json({ ok: false, message: 'Key không tồn tại' });
  
  const deviceId = fingerprint(req);
  
  if (found.used && found.deviceId !== deviceId) 
    return res.status(403).json({ ok: false, message: 'Key đã khóa thiết bị khác' });
    
  if (found.expiresAt && Date.now() > new Date(found.expiresAt).getTime()) 
    return res.status(403).json({ ok: false, message: 'Key đã hết hạn' });
  
  if (!found.used) {
    found.used = true;
    found.deviceId = deviceId;
    found.expiresAt = new Date(Date.now() + KEY_TTL_MS).toISOString();
  }
  
  return res.json({ 
    ok: true, 
    message: 'Xác thực thành công', 
    deviceId, 
    expiresAt: found.expiresAt, 
    remainingMs: new Date(found.expiresAt).getTime() - Date.now(), 
    daysLeft: 14 
  });
});

// API Alias cho giao diện HTML
app.post('/api/check-key', (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(400).json({ ok: false, msg: 'Thiếu key' });
  
  const found = KEYS_DB.keys.find(k => k.key === key.trim().toUpperCase());
  if (!found) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  
  const deviceId = fingerprint(req);
  
  if (found.used && found.deviceId !== deviceId) 
    return res.status(403).json({ ok: false, msg: 'Key đã khóa thiết bị khác' });
    
  if (found.expiresAt && Date.now() > new Date(found.expiresAt).getTime()) 
    return res.status(403).json({ ok: false, msg: 'Key đã hết hạn' });
  
  if (!found.used) {
    found.used = true;
    found.deviceId = deviceId;
    found.expiresAt = new Date(Date.now() + KEY_TTL_MS).toISOString();
  }
  
  return res.json({ 
    ok: true, 
    msg: 'Xác thực thành công', 
    expire: new Date(found.expiresAt).getTime(),
    plan: 'ASTRA-14D'
  });
});

app.post('/api/session-check', (req, res) => {
  const { key } = req.body || {};
  const found = KEYS_DB.keys.find(k => k.key === key);
  if (!found || !found.used) return res.status(404).json({ ok: false });
  if (Date.now() > new Date(found.expiresAt).getTime()) return res.status(403).json({ ok: false, message: 'Hết hạn' });
  return res.json({ ok: true, remainingMs: new Date(found.expiresAt).getTime() - Date.now() });
});

app.get('/api/device-info', (req, res) => {
  res.json({ ok: true, platform: process.platform, uptime: process.uptime(), nodeVersion: process.version, serverTime: new Date().toISOString() });
});

app.get('/api/status', (req, res) => {
  res.json({ online: true, version: '2.1.0-ASTRA', totalKeys: KEYS_DB.keys.length });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log('Server ASTRA đang chạy tại cổng ' + PORT);
});
