# 🚀 ASTRA Server v4.1

Server quản lý key + mod cho game mobile. Production-ready, chạy tốt trên Render.

## 📦 Yêu cầu
- Node.js >= 20
- npm >= 10

## 🏃 Chạy local

```bash
# 1. Clone
git clone <repo-url>
cd astra-server

# 2. Cài dependencies
npm install

# 3. Tạo file .env (copy từ .env.example)
cp .env.example .env
# Rồi sửa ADMIN_SECRET và JWT_SECRET trong .env

# 4. Chạy
npm run dev
# → http://localhost:3000
