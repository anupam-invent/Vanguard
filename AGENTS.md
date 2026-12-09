# AGENTS.md — Vanguard Security System

Small single-process demo app: Express 5 backend + plain HTML/CSS/JS frontend, SQLite via Node's built-in `node:sqlite`. No build step, no test/lint/typecheck scripts, no CI. `README.md` (mostly Bengali) documents the security design and manual attack tests; keep it in sync when behavior changes.

## Commands

- `npm install` then `npm start` (runs `node server.js`). Server on `http://localhost:3000`; override with `PORT`.
- Requires Node **>=22.13** for unflagged `node:sqlite` (`package.json` engines matches; 22.5–22.12 need `--experimental-sqlite`).
- No automated tests exist. Verify changes by restarting the server and exercising the flow in the browser, or via HTTP: `GET /api/csrf-token`, then POST with `-H "X-CSRF-Token: <token>"` and the returned `csrf_pre` cookie.

## Architecture

- `server.js` — the entire API: all routes, `requireAuth` → `requireAdmin` → `verifyCsrf` middleware chain, audit logging, simulated email/SMS.
- `db.js` — singleton `DatabaseSync`, creates all 7 tables and seeds demo users on first load. `security.js` — scrypt hashing, password policy, AES-256-GCM vault, OTP/token helpers, IP/device/UTC+6 helpers.
- `public/` is served statically at `/`; pages load shared `api.js` (CSRF-aware JSON client) and `password.js` (generator/clipboard), plus their own script (`app.js`, `dashboard.js`, `inbox.js`, `generator.js`). No bundler; edit files directly.

## Security wiring (easy to break)

- Every state-changing `POST` needs `X-CSRF-Token`: fetch `/api/csrf-token` before login, or read `csrfToken` from `/api/me` after login. Missing/invalid token → `403` plus a `CSRF_BLOCKED` audit row.
- CSP is strict (`script-src 'self'; style-src 'self'`). Inline `<script>`, `onclick=`-style attributes, and `style="..."` in HTML are blocked — put JS/CSS in `public/` and use `classList`/`element.style` from JS.
- All user-facing timestamps go through `formatUtcPlus6`; SQLite stores UTC via `datetime('now')`. Store UTC, convert only at output.
- Never render user data with `innerHTML` (XSS defense relies on `textContent`); keep queries parameterized with `?`.

## Database / local state

- Schema uses `CREATE TABLE IF NOT EXISTS` with **no migrations**. Adding/altering a column requires a manual `ALTER TABLE` or deleting `cyber_auth.db` (recreates schema and reseeds `admin` / `Admin@1234`, `anupam` / `Anupam@2026`).
- `cyber_auth.db`, `.vault.key`, `.env` are gitignored — never commit them. There is no dotenv loader: set `PORT`/`VAULT_SECRET` in the shell; a `.env` file is ignored at runtime.
- Vault encryption key comes from `.vault.key` (auto-created) or `VAULT_SECRET`. Deleting/rotating either makes existing `vault_items` undecryptable (`GET /api/vault` returns a `500` JSON error); deleting only the DB leaves undecryptable rows behind.
- Sessions and OTPs live in the DB, so restarting the server does not log users out.

## Intentional demo behavior (don't "fix" casually)

- `GET /api/demo-inbox` is intentionally unauthenticated and shows the last 10 notifications across all users; `inbox.html` depends on it for the 2FA/reset-code demo.
- Email/SMS are simulated as rows in `notifications` (OTP codes are only visible through the inbox), not actually sent.
- Lockout is 3 failed attempts → 60s (`423`), sessions 2h, OTPs 5 min; these constants are at the top of `server.js`.
