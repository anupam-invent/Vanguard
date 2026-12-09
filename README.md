# Vanguard Security System

> **Bangladesh University of Business and Technology (BUBT)** — Intake: `44`  
> **Live Demo**: [https://vanguard-bubt.onrender.com](https://vanguard-bubt.onrender.com) &nbsp;|&nbsp; **GitHub**: [anupam-invent/Vanguard](https://github.com/anupam-invent/Vanguard)

## Project Team

| Name | Intake | Student ID |
|---|---|---|
| **Anupam Chakraborty** | 44 | `20235203028` |
| **Rocktim Paul** | 44 | `20235203029` |
| **Jahedur Rahman** | 44 | `20235203020` |

---

## ১. প্রজেক্ট পরিচিতি (Project Overview)

**Vanguard Security System** একটি পূর্ণাঙ্গ সিকিউরিটি-ফার্স্ট ওয়েব অথেনটিকেশন, অ্যাক্সেস কন্ট্রোল এবং এনক্রিপ্টেড পাসওয়ার্ড ভল্ট সিস্টেম।

- **সাধারণ ইউজার**: নিরাপদ রেজিস্ট্রেশন ও লগইন, 2FA, পাসওয়ার্ড রিকভারি, সেশন ও ডিভাইস কন্ট্রোল, শক্তিশালী পাসওয়ার্ড জেনারেট এবং ব্যক্তিগত **AES-256-GCM Password Vault** ব্যবহার করতে পারে।
- **Admin**: সব ইউজারের মতো Password Vault ব্যবহারের পাশাপাশি **User Management** (সার্চ, ইউজার তৈরি, Role পরিবর্তন, লক হওয়া অ্যাকাউন্ট আনলক, ইউজার ডিলিট) এবং **Security Audit Logs** (ক্যাটাগরি ফিল্টার ও CSV এক্সপোর্ট) পরিচালনা করতে পারে।

---

## ২. ব্যবহৃত টেকনোলজি (Tech Stack)

- **Runtime**: Node.js (Built-in `node:crypto`, `node:sqlite`, `node:os`, `node:fs`)
- **Backend**: Express.js (একমাত্র এক্সটার্নাল npm প্যাকেজ — হালকা ও দ্রুত)
- **Database**: SQLite (Node.js বিল্ট-ইন `node:sqlite` → `cyber_auth.db`)
- **Encryption**: `AES-256-GCM` (Vault Passwords) ও `scrypt` (User Passwords)
- **Frontend**: Pure HTML5, CSS3 (**Apple Light Glass UI**, Responsive Mobile Hamburger Drawer), Vanilla JavaScript

---

## ৩. ডাটাবেস ডিজাইন (`SQLite` — `cyber_auth.db`)

`db.js` ফাইলে `PRAGMA foreign_keys = ON` সেট করা আছে যাতে কোনো ইউজার ডিলিট করলে তার সব রিলেটেড ডেটা (`ON DELETE CASCADE`) স্বয়ংক্রিয়ভাবে ডিলিট হয়ে যায়। মোট **৭টি রিলেশনাল টেবিল** রয়েছে:

1. **`users`**: `id`, `username`, `email`, `password_hash`, `role` (`'user'`/`'admin'`), `two_factor_enabled`, `failed_attempts`, `lock_until`, `created_at`
   - *ডিফল্ট ডেমো অ্যাকাউন্ট*:
     - **Admin**: `admin` / `Admin@1234` (`admin@gmail.com`)
     - **User**: `anupam` / `Anupam@2026` (`anupam@gmail.com`)
2. **`sessions`**: `token` (PK), `user_id`, `csrf_token`, `device_name`, `ip_address`, `expires_at`, `created_at` (২ ঘণ্টা মেয়াদি সেশন ও CSRF টোকেন)
3. **`otp_tokens`**: `id`, `user_id`, `purpose` (`'2fa'`, `'2fa_session'`, `'reset'`), `code_hash` (SHA-256), `expires_at`, `used`, `created_at` (৫ মিনিট মেয়াদি ও একবার ব্যবহারযোগ্য)
4. **`known_devices`**: `id`, `user_id`, `device_hash`, `device_name`, `ip_address`, `last_seen`
5. **`notifications`**: `id`, `user_id`, `channel` (`'Email'`/`'SMS'`), `subject`, `message`, `created_at`
6. **`audit_logs`**: `id`, `username`, `event_type`, `details`, `ip_address`, `created_at`
7. **`vault_items`**: `id`, `user_id`, `site_name`, `login_identifier`, `encrypted_password`, `iv`, `auth_tag`, `notes`, `created_at`

---

## ৪. ফাইল-বাই-ফাইল আর্কিটেকচার (Project Structure)

```text
Project-cyber/
├── server.js          # Express সার্ভার, API রাউট, requireAuth, requireAdmin, verifyCsrf
├── db.js              # SQLite কানেকশন, ৭টি টেবিল তৈরি ও ডেমো ইউজার সিডিং
├── security.js        # scrypt হ্যাশিং, পাসওয়ার্ড পলিসি, AES-256-GCM ভল্ট এনক্রিপশন, OTP, IP ও UTC+6
├── .vault.key         # ভল্ট এনক্রিপশনের ৩২-বাইট মাস্টার কী
├── cyber_auth.db      # SQLite ডাটাবেস ফাইল
├── package.json       # প্রজেক্ট কনফিগারেশন ("start": "node server.js")
└── public/
    ├── index.html     # ল্যান্ডিং পেজ (প্রজেক্ট বর্ণনা, হিরো শিল্ড, BUBT টিম, Inbox ও Auth লিংক)
    ├── auth.html      # Sign In, Register, Recover ও 2FA পেজ
    ├── dashboard.html # Security Console (Sidebar + Mobile Drawer, KPI, Search, Vault, Admin, Logs)
    ├── inbox.html     # আলাদা Mail & SMS Inbox (অটো-রিফ্রেশ ইনবক্স)
    ├── api.js         # শেয়ারড API ক্লায়েন্ট (CSRF টোকেন, JSON GET/POST)
    ├── password.js    # শেয়ারড ক্রিপ্টোগ্রাফিক পাসওয়ার্ড জেনারেটর ও কপি হেল্পার
    ├── app.js         # auth.html-এর ফর্ম হ্যান্ডলিং ও লাইভ পাসওয়ার্ড স্ট্রেংথ মিটার
    ├── dashboard.js   # ড্যাশবোর্ড API, সার্চ, ফিল্টার, CSV এক্সপোর্ট ও Vault/Generator
    ├── inbox.js       # /api/demo-inbox থেকে সর্বশেষ ১০টি মেসেজ লোড করা
    ├── generator.js   # ল্যান্ডিং পেজের Strong Password Generator
    ├── styles.css     # Apple Light Glass ডিজাইন সিস্টেম ও রেসপনসিভ CSS
    ├── favicon.svg    # ভ্যানগার্ড শিল্ড লোগো ফ্যাভিকন
    └── images/        # টিম মেম্বারদের অপ্টিমাইজড ছবি ও হিরো শিল্ড (hero-shield.jpg)
```

---

## ৫. নিরাপত্তা ও মূল ফিচারসমূহ (Security Measures A to Z)

1. **Salted Password Hashing (`scrypt` + `timingSafeEqual`)**:
   - রেজিস্ট্রেশনের সময় `crypto.randomBytes(16)` দিয়ে ১৬-বাইট র‍্যান্ডম salt এবং `crypto.scryptSync(password, salt, 64)` দিয়ে `<salt>:<hash>` তৈরি হয়।
   - লগইনের সময় `crypto.timingSafeEqual()` দিয়ে টাইমিং-অ্যাটাক মুক্ত তুলনা হয়।
2. **Strong Password Policy & Strength Meter**:
   - ন্যূনতম ৮ অক্ষর, ১টি Uppercase, ১টি Lowercase, ১টি সংখ্যা ও ১টি Special Character বাধ্যতামূলক (`validatePasswordPolicy`)।
3. **Account Lockout (৩ বার ভুল পাসওয়ার্ড)**:
   - পরপর ৩ বার ভুল পাসওয়ার্ড দিলে ৬০ সেকেন্ডের জন্য অ্যাকাউন্ট লক (`HTTP 423`) হয় ও লাইভ কাউন্টডাউন দেখায়। Admin চাইলে `Unlock` করতে পারে।
4. **Two-Factor Authentication (2FA)**:
   - `crypto.randomInt(100000, 1000000)` দিয়ে ৬-ডিজিট OTP তৈরি হয়ে SHA-256 হ্যাশ আকারে `otp_tokens`-এ (৫ মিনিট মেয়াদ) সেভ হয় এবং `/inbox.html`-এ যায়। `pending_2fa` (`HttpOnly`) কুকি দিয়ে পাসওয়ার্ড বাইপাস রোধ করা হয়েছে।
5. **Password Recovery**:
   - ৫ মিনিট মেয়াদি ৬-ডিজিট রিসেট কোড; পাসওয়ার্ড রিসেট করলে লকআউট খুলে যায় ও নিরাপত্তার জন্য সব পুরোনো সেশন বাতিল হয়।
6. **New Device Login Alert, Real IP & `UTC+6`**:
   - `detectDevice()` ও `resolveIp()` দিয়ে ডিভাইস ও আসল LAN IPv4 শনাক্ত হয়। নতুন ডিভাইস হলে Email ও SMS অ্যালার্ট যায় এবং সব সময় বাংলাদেশ সময় (`UTC+6`)-এ দেখানো হয়।
7. **SQL Injection (SQLi) Defense**:
   - সর্বত্র `node:sqlite`-এর Prepared Statement ও `?` প্লেসহোল্ডার ব্যবহার করা হয়েছে।
8. **XSS (Cross-Site Scripting) Defense**:
   - `Content-Security-Policy` (`script-src 'self'; object-src 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `HttpOnly` কুকি ও ফ্রন্টএন্ডে নিরাপদ `.textContent` রেন্ডারিং।
9. **CSRF (Cross-Site Request Forgery) Defense**:
   - `verifyCsrf` মিডলওয়্যার প্রতিটি `POST` রিকোয়েস্টে `X-CSRF-Token` যাচাই করে (`csrf_pre` ও `session.csrf_token`), সাথে `SameSite=Lax` কুকি ও `Cache-Control: no-store`।
10. **Encrypted Password Vault & Generator (`AES-256-GCM`)**:
    - `window.crypto.getRandomValues()` দিয়ে ৮–৩২ অক্ষরের পাসওয়ার্ড জেনারেট ও কপি করা যায়।
    - ভল্টে সেভ করা পাসওয়ার্ডগুলো `encryptVaultPassword()` দিয়ে `AES-256-GCM` (৩২-বাইট মাস্টার কী + ১২-বাইট র‍্যান্ডম IV + Auth Tag) পদ্ধতিতে এনক্রিপ্ট হয়ে `vault_items` টেবিলে থাকে।
11. **Admin Controls, Search & Reporting**:
    - Overview KPI Strip (`Two-Factor Authentication`, `Active Sessions`, `Known Devices`, `Vault Credentials`), User Management (`+ Add User`, `Role` পরিবর্তন, `Unlock`, `Delete`), এবং Audit Logs (সর্বশেষ ১০টি লগ, ক্যাটাগরি ফিল্টার ও `Export CSV`)।
   - ড্যাশবোর্ডের সব অ্যালার্ট মেসেজ ৫ সেকেন্ড পর স্বয়ংক্রিয়ভাবে অদৃশ্য হয়ে যায় এবং ল্যান্ডিং পেজেও একটি তাৎক্ষণিক **Strong Password Generator** যুক্ত আছে।

---

## ৬. প্রজেক্ট চালানোর নিয়ম (How to Run)

```powershell
npm install
npm start
```

- **Requires**: Node.js `22.13+` (built-in `node:sqlite` without flags)
- **Local URL**: `http://localhost:3000`
- **Live URL**: [https://vanguard-bubt.onrender.com](https://vanguard-bubt.onrender.com)

---

## ৭. সিকিউরিটি অ্যাটাক ও ডিফেন্স টেস্ট করার নিয়ম (How to Test)

1. **Brute-Force Lockout**: `/auth.html`-এ ভুল পাসওয়ার্ড দিয়ে পরপর ৩ বার চেষ্টা করলে ৬০ সেকেন্ডের জন্য অ্যাকাউন্ট লক (`423 Locked`) হবে।
2. **SQL Injection (SQLi)**: Login বা Search বক্সে `' OR '1'='1` দিলে কোনো ডেটা ফাঁস হবে না (প্যারামিটারাইজড `?` কোয়েরির কারণে)।
3. **XSS (Cross-Site Scripting)**: Password Vault-এ `<script>alert('XSS')</script>` সেভ করলে স্ক্রিপ্ট রান হবে না (`textContent` + `CSP`) এবং `F12` কনসোলে `document.cookie`-তে `sid` (`HttpOnly`) দেখাবে না।
4. **CSRF Attack**: লগইন অবস্থায় `F12` কনসোলে `X-CSRF-Token` ছাড়া `fetch('/api/toggle-2fa', { method: 'POST' })` চালালে `403 CSRF validation failed.` দেখাবে ও `CSRF_BLOCKED` লগ হবে।
5. **2FA & New Device Alert**: Incognito বা মোবাইল থেকে লগইন করলে `/inbox.html`-এ ৬-ডিজিটের OTP যাবে এবং লগইন শেষে `New device login detected!` অ্যালার্ট দেখাবে।

---

## ৮. স্যারকে বলার জন্য ৩০ সেকেন্ডের Viva Summary

> "Sir, our project is **Vanguard Security System**, built with Node.js, Express, and SQLite. It provides salted `scrypt` password hashing, strict password policies, 6-digit 2FA via an isolated simulated Mail & SMS Inbox, 3-attempt brute-force lockout, session-revoking password recovery, and new device login alerts. After login, users also get an **AES-256-GCM** encrypted Password Vault and cryptographic Password Generator, while admins can manage users, search logs, and export CSV audit reports. We defended against SQLi with parameterized queries, XSS with strict CSP, HttpOnly cookies, and safe DOM rendering, and CSRF with per-session `X-CSRF-Token` validation and `SameSite` cookies."
