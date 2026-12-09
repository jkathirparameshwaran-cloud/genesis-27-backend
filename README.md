# GENESIS '27 — Backend API Service (Azure)

This folder is an **individually deployable Node.js REST API service** for Azure App Service or Azure Container Apps. It handles authentication, coordinator RBAC, PPTX file validation, Round 2 payment workflows, support tickets, and connects to Supabase over HTTPS.

## Structure

- `src/server.ts` — Node.js HTTP server (`PORT` / `8080`), CORS handling, and route dispatcher.
- `src/controllers/` — Route handlers (`/api/bootstrap`, `/api/auth/session`, `/api/auth/callback`, `/api/admin/auth`, `/api/admin/overview`, `/api/teams`, `/api/payments/manual`, `/api/queries`, `/api/files/download`).
- `src/auth/` — Session resolution & HMAC-SHA256 cryptographic token signing/revocation.
- `src/security/` — Origin/CORS CSRF checks, rate limiting, UUID validation, and PPT/PPTX magic-byte verification.
- `src/validation/` — Zod request schemas.
- `src/db/` — Supabase client + repository (with local JSON store fallback for offline development).
- `Dockerfile`, `render.yaml` & `.deployment` — Ready for **Render (Free)**, **Railway**, or **Azure App Service / Container Apps**.

## Deploy Individually (Free Alternatives or Azure)

### Option A: Render (Free Web Service — No Credit Card Required)
1. Push the `backend/` folder (or the whole repo with Root Directory = `backend`) to GitHub.
2. In **Render Dashboard → New → Web Service**, connect your repo:
   - **Root Directory:** `backend`
   - **Runtime:** `Node`
   - **Build Command:** `npm install && npm run build`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/health`
   *(Or use the included `render.yaml` Blueprint!)*
3. Add Environment Variables from `.env.example` (`ADMIN_SECRET`, `SESSION_SECRET`, `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `FRONTEND_URL=https://genesis-27.vercel.app`, `CORS_ALLOWED_ORIGINS=https://genesis-27.vercel.app`).

### Option B: Railway / Docker
Deploy `backend/` directly with the included `Dockerfile` (`PORT=8080`).

### Option C: Azure App Service (Node 22 LTS)
1. Set Root / Deploy Directory to `backend/`.
2. Build command: `npm install && npm run build`
3. Startup command: `npm start` (`node dist/server.js`)
4. Configure App Settings from `.env.example`.
