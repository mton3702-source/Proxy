const express = require('express');
const crypto = require('crypto');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

// ==========================================
// DATABASE KEYS (LƯU CẢ THÔNG TIN THIẾT BỊ)
// ==========================================
const KEYS_DB = {
  keys: [
    { key: "ASTRA-VIP-8888", plan: "VIP", durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null },
    { key: "ASTRA-VIP-9999", plan: "VIP", durationDays: 30, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null },
    { key: "ASTRA-PRO-1111", plan: "PRO", durationDays: 14, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null },
    { key: "ASTRA-PRO-2222", plan: "PRO", durationDays: 14, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null },
    { key: "ASTRA-FREE-0000", plan: "FREE", durationDays: 3, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null },
    { key: "ASTRA-TEST-1234", plan: "FREE", durationDays: 3, used: false, hwid: null, iccid: null, meid: null, deviceName: null, expiresAt: null }
  ]
};

// Hàm tạo HWID
function getHWID(req) {
  const raw = (req.headers['user-agent'] || '') + (req.ip || '') + (req.headers['accept-language'] || '');
  return crypto.createHash('sha256').update(raw).digest('hex').substring(0, 32);
}

// Hàm dọn rác
function cleanExpiredKeys() {
  const now = Date.now();
  KEYS_DB.keys = KEYS_DB.keys.filter(k => !k.expiresAt || new Date(k.expiresAt).getTime() > now);
}
setInterval(cleanExpiredKeys, 60 * 60 * 1000);

// ==========================================
// API 1: XÁC THỰC KEY (CHỈ CHECK KEY)
// ==========================================
app.post('/api/check-key', (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(400).json({ ok: false, msg: 'Thiếu key' });
  
  const found = KEYS_DB.keys.find(k => k.key === key.trim().toUpperCase());
  if (!found) return res.status(404).json({ ok: false, msg: 'Key không tồn tại' });
  
  if (found.expiresAt && Date.now() > new Date(found.expiresAt).getTime()) {
    return res.status(403).json({ ok: false, msg: 'Key đã hết hạn' });
  }
  
  if (!found.used) {
    found.used = true;
    const ms = found.durationDays * 24 * 60 * 60 * 1000;
    found.expiresAt = new Date(Date.now() + ms).toISOString();
  }
  
  return res.json({ 
    ok: true, 
    msg: 'Xác thực thành công', 
    expire: new Date(found.expiresAt).getTime(),
    plan: found.plan,
    isDeviceRegistered: !!found.iccid // Báo cho Client biết đã đăng ký thiết bị chưa
  });
});

// ==========================================
// API 2: ĐĂNG KÝ THIẾT BỊ (ICCID & MEID) - MỚI
// ==========================================
app.post('/api/register-device', (req, res) => {
  const { key, iccid, meid, deviceName, hwid } = req.body || {};
  if (!key || !iccid || !meid) return res.status(400).json({ ok: false, msg: 'Thiếu thông tin' });
  
  const found = KEYS_DB.keys.find(k => k.key === key.trim().toUpperCase());
  if (!found) return res.status(404).json({ ok: false, msg: 'Key không hợp lệ' });

  // Nếu thiết bị đã đăng ký trước đó
  if (found.iccid && found.meid) {
    if (found.iccid !== iccid || found.meid !== meid) {
      return res.status(403).json({ ok: false, msg: 'Key này đã liên kết với thiết bị khác!' });
    }
    // Nếu đúng thiết bị cũ, cập nhật lại tên (nếu có đổi)
    if (deviceName) found.deviceName = deviceName;
    return res.json({ ok: true, msg: 'Thiết bị đã được xác thực trước đó', deviceName: found.deviceName || 'iPhone' });
  }

  // Lần đầu đăng ký -> Lưu ICCID, MEID và Tên
  found.iccid = iccid;
  found.meid = meid;
  found.deviceName = deviceName || 'iPhone';
  found.hwid = hwid || getHWID(req);

  return res.json({ 
    ok: true, 
    msg: 'Đăng ký thiết bị thành công', 
    deviceName: found.deviceName 
  });
});

// API Trạng thái
app.get('/api/status', (req, res) => {
  cleanExpiredKeys();
  res.json({ online: true, version: '2.3.0-ASTRA', totalKeys: KEYS_DB.keys.length });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log('Server ASTRA v2.3 (Có khóa Thiết bị) đang chạy tại cổng ' + PORT);
});
