const path = require('node:path');
const express = require('express');
const db = require('./db');
const {
  hashPassword,
  verifyPassword,
  validatePasswordPolicy,
  encryptVaultPassword,
  decryptVaultPassword,
  generateToken,
  generateOTP,
  hashToken,
  parseCookies,
  detectDevice,
  resolveIp,
  formatUtcPlus6,
  securityHeaders,
} = require('./security');

const app = express();
const PORT = process.env.PORT || 3000;

const MAX_FAILED_ATTEMPTS = 3;
const LOCKOUT_MS = 60 * 1000;
const SESSION_TTL_MS = 2 * 60 * 60 * 1000;
const OTP_TTL_MS = 5 * 60 * 1000;
const USERNAME_RE = /^[a-zA-Z0-9_]{3,24}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Global middleware
app.disable('x-powered-by');
app.use(securityHeaders);
app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api', (req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.body == null) req.body = {};
  req.client = detectDevice(req);
  next();
});

// Helper: validate username, email, and password policy for account creation
function validateAccountInput(username, email, password) {
  if (!USERNAME_RE.test(username)) {
    return 'Username must be 3-24 characters (letters, numbers, underscore only).';
  }
  if (!EMAIL_RE.test(email)) {
    return 'Please provide a valid email address.';
  }
  const policy = validatePasswordPolicy(password);
  return policy.valid ? null : policy.errors[0];
}

// Helper: remove expired sessions and one-time codes
function pruneExpired() {
  const now = Date.now();
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
  db.prepare('DELETE FROM otp_tokens WHERE expires_at <= ?').run(now);
}
pruneExpired();
setInterval(pruneExpired, 15 * 60 * 1000).unref();

// Helper: write a record to security audit logs
function logAudit(username, eventType, details, ip) {
  db.prepare(
    'INSERT INTO audit_logs (username, event_type, details, ip_address) VALUES (?, ?, ?, ?)'
  ).run(username || 'anonymous', eventType, details, ip || '127.0.0.1');
}

// Helper: write a simulated Email/SMS notification
function sendNotification(userId, channel, subject, message) {
  db.prepare(
    'INSERT INTO notifications (user_id, channel, subject, message) VALUES (?, ?, ?, ?)'
  ).run(userId, channel, subject, message);
}

// Helper: load active session from HttpOnly cookie
function getActiveSession(req) {
  const cookies = parseCookies(req);
  const sid = cookies.sid;
  if (!sid) return null;

  const session = db
    .prepare(
      `SELECT s.*, u.username, u.email, u.role, u.two_factor_enabled
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ?`
    )
    .get(sid);

  if (!session) return null;
  if (Date.now() > session.expires_at) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(sid);
    return null;
  }
  return session;
}

// Middleware: require authenticated session
function requireAuth(req, res, next) {
  const session = getActiveSession(req);
  if (!session) {
    return res.status(401).json({ error: 'Authentication required. Please log in.' });
  }
  req.session = session;
  next();
}

// Middleware: require admin role
function requireAdmin(req, res, next) {
  if (req.session.role !== 'admin') {
    return res.status(403).json({ error: 'Admin privileges required.' });
  }
  next();
}

// Helper: normalize IP and UTC+6 timestamp for audit log rows
function formatLogRow(row) {
  return {
    ...row,
    ip_address: resolveIp(row.ip_address),
    created_at: formatUtcPlus6(row.created_at),
  };
}

// Middleware: verify CSRF token for state-changing requests
function verifyCsrf(req, res, next) {
  const headerToken = req.headers['x-csrf-token'];
  const { ip } = req.client;
  const activeSession = req.session || getActiveSession(req);

  if (activeSession && headerToken && headerToken === activeSession.csrf_token) {
    return next();
  }

  const cookies = parseCookies(req);
  if (headerToken && cookies.csrf_pre && headerToken === cookies.csrf_pre) {
    return next();
  }

  logAudit(
    activeSession ? activeSession.username : 'anonymous',
    'CSRF_BLOCKED',
    activeSession ? 'Invalid or missing session CSRF token.' : 'Invalid or missing pre-auth CSRF token.',
    ip
  );
  return res.status(403).json({ error: 'CSRF validation failed.' });
}

// Helper: complete login, create session, and check for new device
function completeLogin(req, res, user) {
  const { deviceName, deviceHash, ip } = req.client;
  const sessionToken = generateToken(32);
  const csrfToken = generateToken(24);
  const expiresAt = Date.now() + SESSION_TTL_MS;

  db.prepare(
    `INSERT INTO sessions (token, user_id, csrf_token, device_name, ip_address, expires_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(sessionToken, user.id, csrfToken, deviceName, ip, expiresAt);

  // Check if this device has been seen before for this user
  const known = db
    .prepare('SELECT id FROM known_devices WHERE user_id = ? AND device_hash = ?')
    .get(user.id, deviceHash);

  let isNewDevice = false;
  if (!known) {
    isNewDevice = true;
    db.prepare(
      'INSERT INTO known_devices (user_id, device_hash, device_name, ip_address) VALUES (?, ?, ?, ?)'
    ).run(user.id, deviceHash, deviceName, ip);

    const alertMsg = `New device login detected on ${deviceName} (IP: ${ip}). If this was not you, change your password immediately.`;
    sendNotification(user.id, 'Email', 'New Device Login Alert', alertMsg);
    sendNotification(user.id, 'SMS', 'Security Alert', alertMsg);
    logAudit(user.username, 'NEW_DEVICE_LOGIN', `New device alert sent: ${deviceName}`, ip);
  } else {
    db.prepare(
      "UPDATE known_devices SET last_seen = datetime('now'), ip_address = ? WHERE id = ?"
    ).run(ip, known.id);
  }

  logAudit(user.username, 'LOGIN_SUCCESS', `Logged in from ${deviceName}`, ip);

  // Set HttpOnly + SameSite=Lax session cookie
  res.cookie('sid', sessionToken, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_TTL_MS,
  });

  // Clear temporary 2FA cookie if present
  res.clearCookie('pending_2fa', { path: '/' });

  return res.json({
    message: 'Login successful.',
    isNewDevice,
    deviceName,
    user: {
      id: user.id,
      username: user.username,
      email: user.email,
      role: user.role,
    },
  });
}

// ==========================================
// 1. CSRF Token Endpoint
// ==========================================
app.get('/api/csrf-token', (req, res) => {
  const session = getActiveSession(req);
  if (session) {
    return res.json({ csrfToken: session.csrf_token });
  }
  const cookies = parseCookies(req);
  let csrfToken = cookies.csrf_pre;
  if (!csrfToken) {
    csrfToken = generateToken(24);
    res.cookie('csrf_pre', csrfToken, {
      httpOnly: false,
      sameSite: 'lax',
      path: '/',
    });
  }
  return res.json({ csrfToken });
});

// ==========================================
// 2. Registration Endpoint
// ==========================================
app.post('/api/register', verifyCsrf, (req, res) => {
  const { ip } = req.client;
  const username = String(req.body.username || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const enable2fa = req.body.enable2fa !== false;

  const validationError = validateAccountInput(username, email, password);
  if (validationError) {
    return res.status(400).json({ error: validationError });
  }

  const existing = db
    .prepare('SELECT id FROM users WHERE username = ? OR email = ?')
    .get(username, email);
  if (existing) {
    return res.status(409).json({ error: 'Username or email is already registered.' });
  }

  const passwordHash = hashPassword(password);
  const result = db
    .prepare(
      'INSERT INTO users (username, email, password_hash, role, two_factor_enabled) VALUES (?, ?, ?, ?, ?)'
    )
    .run(username, email, passwordHash, 'user', enable2fa ? 1 : 0);

  logAudit(username, 'REGISTER', 'New user account registered.', ip);
  sendNotification(
    result.lastInsertRowid,
    'Email',
    'Welcome to Vanguard Security System',
    `Account '${username}' created with ${enable2fa ? '2FA enabled' : '2FA disabled'}.`
  );

  return res.status(201).json({
    message: 'Registration successful! You can now log in.',
  });
});

// ==========================================
// 3. Login Endpoint (with 3-attempt Lockout & 2FA)
// ==========================================
app.post('/api/login', verifyCsrf, (req, res) => {
  const { ip } = req.client;
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required.' });
  }

  // Parameterized query prevents SQL Injection
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!user) {
    logAudit(username, 'LOGIN_FAILED', 'Unknown username attempted login.', ip);
    return res.status(401).json({ error: 'Invalid username or password.' });
  }

  // Check account lockout status
  if (user.lock_until) {
    if (Date.now() < user.lock_until) {
      const remainingSeconds = Math.ceil((user.lock_until - Date.now()) / 1000);
      logAudit(user.username, 'LOCKED_ATTEMPT', `Blocked login during ${remainingSeconds}s lockout.`, ip);
      return res.status(423).json({
        error: `Account temporarily locked due to failed attempts. Try again in ${remainingSeconds}s.`,
        locked: true,
        remainingSeconds,
      });
    }
    // Lockout expired: reset counters so the user gets a fresh 3 attempts
    db.prepare('UPDATE users SET failed_attempts = 0, lock_until = NULL WHERE id = ?').run(user.id);
    user.failed_attempts = 0;
    user.lock_until = null;
  }

  // Verify password hash
  const validPassword = verifyPassword(password, user.password_hash);
  if (!validPassword) {
    const attempts = user.failed_attempts + 1;
    if (attempts >= MAX_FAILED_ATTEMPTS) {
      const lockUntil = Date.now() + LOCKOUT_MS;
      db.prepare('UPDATE users SET failed_attempts = ?, lock_until = ? WHERE id = ?').run(
        attempts,
        lockUntil,
        user.id
      );
      logAudit(user.username, 'ACCOUNT_LOCKED', `Account locked for 60s after ${attempts} failed attempts.`, ip);
      sendNotification(
        user.id,
        'Email',
        'Account Temporarily Locked',
        `Your account was locked for 60 seconds after ${attempts} failed login attempts from IP ${ip}.`
      );
      return res.status(423).json({
        error: 'Too many failed attempts (3/3). Account locked for 60 seconds.',
        locked: true,
        remainingSeconds: 60,
      });
    }

    db.prepare('UPDATE users SET failed_attempts = ? WHERE id = ?').run(attempts, user.id);
    logAudit(user.username, 'LOGIN_FAILED', `Wrong password (${attempts}/${MAX_FAILED_ATTEMPTS}).`, ip);
    return res.status(401).json({
      error: `Invalid username or password. (${attempts}/${MAX_FAILED_ATTEMPTS} failed attempts)`,
    });
  }

  // Password is correct: reset failed attempts & lock
  db.prepare('UPDATE users SET failed_attempts = 0, lock_until = NULL WHERE id = ?').run(user.id);

  // If 2FA is enabled, issue a 6-digit OTP and require verification
  if (user.two_factor_enabled) {
    const otp = generateOTP();
    const expiresAt = Date.now() + OTP_TTL_MS;

    // Invalidate previous unused 2FA codes for this user
    db.prepare("UPDATE otp_tokens SET used = 1 WHERE user_id = ? AND purpose = '2fa'").run(user.id);
    db.prepare(
      "INSERT INTO otp_tokens (user_id, purpose, code_hash, expires_at) VALUES (?, '2fa', ?, ?)"
    ).run(user.id, hashToken(otp), expiresAt);

    sendNotification(
      user.id,
      'SMS',
      'Your 2FA Verification Code',
      `Your 6-digit login verification code is: ${otp} (valid for 5 minutes).`
    );
    logAudit(user.username, '2FA_ISSUED', '2FA OTP generated and sent to user.', ip);

    // Store a short-lived HttpOnly cookie binding this browser to the pending 2FA check
    const pendingToken = generateToken(16);
    db.prepare(
      "INSERT INTO otp_tokens (user_id, purpose, code_hash, expires_at) VALUES (?, '2fa_session', ?, ?)"
    ).run(user.id, hashToken(pendingToken), expiresAt);

    res.cookie('pending_2fa', pendingToken, {
      httpOnly: true,
      sameSite: 'lax',
      path: '/',
      maxAge: OTP_TTL_MS,
    });

    return res.json({
      requires2FA: true,
      username: user.username,
      message: 'Enter the 6-digit verification code sent to your registered email or SMS.',
    });
  }

  return completeLogin(req, res, user);
});

// ==========================================
// 4. Verify 2FA Endpoint
// ==========================================
app.post('/api/verify-2fa', verifyCsrf, (req, res) => {
  const { ip } = req.client;
  const cookies = parseCookies(req);
  const pendingToken = cookies.pending_2fa;
  const code = String(req.body.code || '').trim();

  if (!pendingToken) {
    return res.status(401).json({ error: '2FA session expired. Please log in again.' });
  }

  const pendingRow = db
    .prepare(
      `SELECT * FROM otp_tokens
       WHERE purpose = '2fa_session' AND code_hash = ? AND used = 0 AND expires_at > ?`
    )
    .get(hashToken(pendingToken), Date.now());

  if (!pendingRow) {
    return res.status(401).json({ error: '2FA session invalid or expired. Please log in again.' });
  }

  const otpRow = db
    .prepare(
      `SELECT * FROM otp_tokens
       WHERE user_id = ? AND purpose = '2fa' AND code_hash = ? AND used = 0 AND expires_at > ?`
    )
    .get(pendingRow.user_id, hashToken(code), Date.now());

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(pendingRow.user_id);

  if (!otpRow) {
    logAudit(user?.username || 'unknown', '2FA_FAILED', 'Invalid or expired 2FA code submitted.', ip);
    return res.status(401).json({ error: 'Invalid or expired 2FA code.' });
  }

  db.prepare('UPDATE otp_tokens SET used = 1 WHERE id IN (?, ?)').run(otpRow.id, pendingRow.id);
  logAudit(user.username, '2FA_VERIFIED', '2FA verification succeeded.', ip);

  return completeLogin(req, res, user);
});

// ==========================================
// 5. Password Recovery (Forgot & Reset)
// ==========================================
app.post('/api/forgot-password', verifyCsrf, (req, res) => {
  const { ip } = req.client;
  const identifier = String(req.body.identifier || '').trim();

  const user = db
    .prepare('SELECT * FROM users WHERE username = ? OR email = ?')
    .get(identifier, identifier.toLowerCase());

  if (user) {
    const resetCode = generateOTP();
    const expiresAt = Date.now() + OTP_TTL_MS;

    db.prepare("UPDATE otp_tokens SET used = 1 WHERE user_id = ? AND purpose = 'reset'").run(user.id);
    db.prepare(
      "INSERT INTO otp_tokens (user_id, purpose, code_hash, expires_at) VALUES (?, 'reset', ?, ?)"
    ).run(user.id, hashToken(resetCode), expiresAt);

    sendNotification(
      user.id,
      'Email',
      'Password Recovery Code',
      `Use this 6-digit code to reset your password: ${resetCode} (expires in 5 minutes).`
    );
    logAudit(user.username, 'PASSWORD_RESET_REQUEST', 'Password recovery OTP issued.', ip);
  }

  // Generic response prevents username/email enumeration
  return res.json({
    message: 'If an account matches that username or email, a recovery code has been sent.',
  });
});

app.post('/api/reset-password', verifyCsrf, (req, res) => {
  const { ip } = req.client;
  const identifier = String(req.body.identifier || '').trim();
  const code = String(req.body.code || '').trim();
  const newPassword = String(req.body.newPassword || '');

  const policy = validatePasswordPolicy(newPassword);
  if (!policy.valid) {
    return res.status(400).json({ error: policy.errors[0], policyErrors: policy.errors });
  }

  const user = db
    .prepare('SELECT * FROM users WHERE username = ? OR email = ?')
    .get(identifier, identifier.toLowerCase());

  if (!user) {
    return res.status(400).json({ error: 'Invalid recovery code or account.' });
  }

  const tokenRow = db
    .prepare(
      `SELECT * FROM otp_tokens
       WHERE user_id = ? AND purpose = 'reset' AND code_hash = ? AND used = 0 AND expires_at > ?`
    )
    .get(user.id, hashToken(code), Date.now());

  if (!tokenRow) {
    logAudit(user.username, 'PASSWORD_RESET_FAILED', 'Invalid or expired recovery code.', ip);
    return res.status(400).json({ error: 'Invalid or expired recovery code.' });
  }

  db.prepare('UPDATE otp_tokens SET used = 1 WHERE id = ?').run(tokenRow.id);
  db.prepare(
    'UPDATE users SET password_hash = ?, failed_attempts = 0, lock_until = NULL WHERE id = ?'
  ).run(hashPassword(newPassword), user.id);

  // Revoke all active sessions after password reset
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user.id);

  logAudit(user.username, 'PASSWORD_RESET_SUCCESS', 'Password updated and old sessions revoked.', ip);
  sendNotification(
    user.id,
    'Email',
    'Password Changed',
    'Your password was successfully reset and all previous sessions were logged out.'
  );

  return res.json({ message: 'Password reset successful! Please log in with your new password.' });
});

// ==========================================
// 6. Authenticated User & Dashboard Endpoints
// ==========================================
app.get('/api/me', requireAuth, (req, res) => {
  const sessions = db
    .prepare(
      'SELECT token, device_name, ip_address, created_at, expires_at FROM sessions WHERE user_id = ? ORDER BY created_at DESC'
    )
    .all(req.session.user_id)
    .map((s) => ({
      id: s.token.slice(0, 12),
      tokenPrefix: s.token.slice(0, 12),
      isCurrent: s.token === req.session.token,
      device_name: s.device_name,
      ip_address: resolveIp(s.ip_address),
      created_at: formatUtcPlus6(s.created_at),
    }));

  const devices = db
    .prepare(
      'SELECT id, device_name, ip_address, last_seen FROM known_devices WHERE user_id = ? ORDER BY last_seen DESC'
    )
    .all(req.session.user_id)
    .map((d) => ({
      ...d,
      ip_address: resolveIp(d.ip_address),
      last_seen: formatUtcPlus6(d.last_seen),
    }));

  const notifications = db
    .prepare(
      "SELECT id, channel, subject, message, created_at FROM notifications WHERE user_id = ? AND channel != 'SMS' AND subject NOT LIKE '%2FA%' ORDER BY id DESC LIMIT 5"
    )
    .all(req.session.user_id)
    .map((n) => ({ ...n, created_at: formatUtcPlus6(n.created_at) }));

  return res.json({
    user: {
      id: req.session.user_id,
      username: req.session.username,
      email: req.session.email,
      role: req.session.role,
      twoFactorEnabled: Boolean(req.session.two_factor_enabled),
    },
    csrfToken: req.session.csrf_token,
    sessions,
    devices,
    notifications,
  });
});

app.post('/api/toggle-2fa', requireAuth, verifyCsrf, (req, res) => {
  const { ip } = req.client;
  const nextState = req.session.two_factor_enabled ? 0 : 1;
  db.prepare('UPDATE users SET two_factor_enabled = ? WHERE id = ?').run(
    nextState,
    req.session.user_id
  );
  logAudit(
    req.session.username,
    '2FA_TOGGLED',
    `Two-factor authentication ${nextState ? 'enabled' : 'disabled'}.`,
    ip
  );
  return res.json({
    twoFactorEnabled: Boolean(nextState),
    message: `Two-factor authentication ${nextState ? 'enabled' : 'disabled'}.`,
  });
});

app.post('/api/revoke-session', requireAuth, verifyCsrf, (req, res) => {
  const prefix = String(req.body.tokenPrefix || '');
  if (!prefix) {
    return res.status(400).json({ error: 'Session prefix required.' });
  }
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND token LIKE ?').run(
    req.session.user_id,
    `${prefix}%`
  );
  return res.json({ message: 'Session revoked.' });
});

app.post('/api/logout', requireAuth, verifyCsrf, (req, res) => {
  const { ip } = req.client;
  db.prepare('DELETE FROM sessions WHERE token = ?').run(req.session.token);
  logAudit(req.session.username, 'LOGOUT', 'User logged out.', ip);
  res.clearCookie('sid', { path: '/' });
  return res.json({ message: 'Logged out successfully.' });
});

// ==========================================
// 7. Dashboard Search & Admin Endpoints
// ==========================================
app.get('/api/dashboard/search', requireAuth, (req, res) => {
  const q = String(req.query.q || '').trim();
  const category = String(req.query.category || 'all').trim();
  const pattern = `%${q}%`;
  const now = Date.now();

  let categoryClause = '';
  if (category === 'auth') {
    categoryClause = " AND (event_type LIKE '%LOGIN%' OR event_type LIKE '%2FA%' OR event_type LIKE '%LOGOUT%' OR event_type LIKE '%REGISTER%')";
  } else if (category === 'failed') {
    categoryClause = " AND (event_type LIKE '%FAILED%' OR event_type LIKE '%LOCKED%')";
  } else if (category === 'blocked') {
    categoryClause = " AND (event_type LIKE '%BLOCKED%' OR event_type LIKE '%NEW_DEVICE%')";
  }

  if (req.session.role === 'admin') {
    // Parameterized LIKE queries — completely immune to SQL Injection
    const users = db
      .prepare(
        `SELECT id, username, email, role, two_factor_enabled, failed_attempts, lock_until, created_at
         FROM users
         WHERE username LIKE ? OR email LIKE ? OR role LIKE ?
         ORDER BY id ASC`
      )
      .all(pattern, pattern, pattern)
      .map((u) => ({
        ...u,
        isLocked: Boolean(u.lock_until && now < u.lock_until),
      }));

    const logs = db
      .prepare(
        `SELECT id, username, event_type, details, ip_address, created_at
         FROM audit_logs
         WHERE (username LIKE ? OR event_type LIKE ? OR details LIKE ?)${categoryClause}
         ORDER BY id DESC
         LIMIT 10`
      )
      .all(pattern, pattern, pattern)
      .map(formatLogRow);

    return res.json({ role: 'admin', users, logs });
  }

  // Regular user: search their own security logs and notifications
  const logs = db
    .prepare(
      `SELECT id, username, event_type, details, ip_address, created_at
       FROM audit_logs
       WHERE username = ? AND (event_type LIKE ? OR details LIKE ?)${categoryClause}
       ORDER BY id DESC
       LIMIT 10`
    )
    .all(req.session.username, pattern, pattern)
    .map(formatLogRow);

  const notifications = db
    .prepare(
      `SELECT id, channel, subject, message, created_at
       FROM notifications
       WHERE user_id = ? AND channel != 'SMS' AND subject NOT LIKE '%2FA%' AND (subject LIKE ? OR message LIKE ?)
       ORDER BY id DESC
       LIMIT 5`
    )
    .all(req.session.user_id, pattern, pattern)
    .map((n) => ({ ...n, created_at: formatUtcPlus6(n.created_at) }));

  return res.json({ role: 'user', logs, notifications });
});

app.post('/api/admin/unlock', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
  const userId = Number(req.body.userId);
  const target = db.prepare('SELECT username FROM users WHERE id = ?').get(userId);
  if (!target) {
    return res.status(404).json({ error: 'User not found.' });
  }

  db.prepare('UPDATE users SET failed_attempts = 0, lock_until = NULL WHERE id = ?').run(userId);
  const { ip } = req.client;
  logAudit(req.session.username, 'ADMIN_UNLOCK', `Unlocked user '${target.username}'.`, ip);

  return res.json({ message: `Account '${target.username}' unlocked.` });
});

app.post('/api/admin/delete-user', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
  const userId = Number(req.body.userId);
  if (!Number.isInteger(userId) || userId <= 0) {
    return res.status(400).json({ error: 'Invalid user ID.' });
  }
  if (userId === req.session.user_id) {
    return res.status(400).json({ error: 'You cannot delete your own active admin account.' });
  }

  const target = db.prepare('SELECT username FROM users WHERE id = ?').get(userId);
  if (!target) {
    return res.status(404).json({ error: 'User not found.' });
  }

  db.prepare('DELETE FROM users WHERE id = ?').run(userId);
  const { ip } = req.client;
  logAudit(req.session.username, 'ADMIN_DELETE_USER', `Deleted user '${target.username}'.`, ip);

  return res.json({ message: `User '${target.username}' deleted.` });
});

app.post('/api/admin/create-user', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
  const username = String(req.body.username || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const role = req.body.role === 'admin' ? 'admin' : 'user';

  const validationError = validateAccountInput(username, email, password);
  if (validationError) {
    return res.status(400).json({ error: validationError });
  }
  const existing = db.prepare('SELECT id FROM users WHERE username = ? OR email = ?').get(username, email);
  if (existing) {
    return res.status(409).json({ error: 'Username or email already exists.' });
  }

  db.prepare(
    'INSERT INTO users (username, email, password_hash, role, two_factor_enabled) VALUES (?, ?, ?, ?, 1)'
  ).run(username, email, hashPassword(password), role);

  const { ip } = req.client;
  logAudit(req.session.username, 'ADMIN_CREATE_USER', `Created ${role} account '${username}'.`, ip);
  return res.status(201).json({ message: `User '${username}' (${role}) created.` });
});

app.post('/api/admin/toggle-role', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
  const userId = Number(req.body.userId);
  if (userId === req.session.user_id) {
    return res.status(400).json({ error: 'You cannot change your own active admin role.' });
  }
  const target = db.prepare('SELECT username, role FROM users WHERE id = ?').get(userId);
  if (!target) {
    return res.status(404).json({ error: 'User not found.' });
  }
  const nextRole = target.role === 'admin' ? 'user' : 'admin';
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(nextRole, userId);

  const { ip } = req.client;
  logAudit(
    req.session.username,
    'ADMIN_ROLE_CHANGE',
    `Changed '${target.username}' role from ${target.role} to ${nextRole}.`,
    ip
  );
  return res.json({ message: `User '${target.username}' is now ${nextRole.toUpperCase()}.` });
});

// ==========================================
// 7b. Profile Password Change
// ==========================================
app.post('/api/change-password', requireAuth, verifyCsrf, (req, res) => {
  const currentPassword = String(req.body.currentPassword || '');
  const newPassword = String(req.body.newPassword || '');

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.user_id);
  if (!user || !verifyPassword(currentPassword, user.password_hash)) {
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }
  const policy = validatePasswordPolicy(newPassword);
  if (!policy.valid) {
    return res.status(400).json({ error: policy.errors[0] });
  }

  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(
    hashPassword(newPassword),
    req.session.user_id
  );
  const { ip } = req.client;
  logAudit(req.session.username, 'PASSWORD_CHANGED', 'User updated account password.', ip);
  sendNotification(
    req.session.user_id,
    'Email',
    'Password Updated',
    'Your account password was changed from the Security Console.'
  );
  return res.json({ message: 'Password updated successfully.' });
});

// ==========================================
// 7c. Encrypted Password Vault (AES-256-GCM)
// ==========================================
app.get('/api/vault', requireAuth, (req, res) => {
  const q = String(req.query.q || '').trim();
  const pattern = `%${q}%`;

  let rows;
  try {
    rows = db
      .prepare(
        `SELECT id, site_name, login_identifier, encrypted_password, iv, auth_tag, notes, created_at
         FROM vault_items
         WHERE user_id = ? AND (site_name LIKE ? OR login_identifier LIKE ? OR notes LIKE ?)
         ORDER BY id DESC`
      )
      .all(req.session.user_id, pattern, pattern, pattern)
      .map((item) => ({
        id: item.id,
        siteName: item.site_name,
        loginIdentifier: item.login_identifier,
        password: decryptVaultPassword(item.encrypted_password, item.iv, item.auth_tag),
        notes: item.notes,
        createdAt: formatUtcPlus6(item.created_at),
      }));
  } catch {
    return res.status(500).json({
      error: 'Vault decryption failed. The encryption key no longer matches the stored credentials.',
    });
  }

  return res.json({ items: rows });
});

app.post('/api/vault', requireAuth, verifyCsrf, (req, res) => {
  const siteName = String(req.body.siteName || '').trim();
  const loginIdentifier = String(req.body.loginIdentifier || '').trim();
  const password = String(req.body.password || '');
  const notes = String(req.body.notes || '').trim();

  if (!siteName || !loginIdentifier || !password) {
    return res.status(400).json({ error: 'Site name, username/email, and password are required.' });
  }
  if (siteName.length > 80 || loginIdentifier.length > 120 || notes.length > 240) {
    return res.status(400).json({ error: 'One or more fields are too long.' });
  }

  const { encrypted, iv, authTag } = encryptVaultPassword(password);
  db.prepare(
    `INSERT INTO vault_items (user_id, site_name, login_identifier, encrypted_password, iv, auth_tag, notes)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(req.session.user_id, siteName, loginIdentifier, encrypted, iv, authTag, notes);

  const { ip } = req.client;
  logAudit(req.session.username, 'VAULT_ITEM_ADDED', `Saved encrypted credential for '${siteName}'.`, ip);
  return res.status(201).json({ message: `Credential for '${siteName}' encrypted and saved.` });
});

app.post('/api/vault/delete', requireAuth, verifyCsrf, (req, res) => {
  const itemId = Number(req.body.itemId);
  if (!Number.isInteger(itemId) || itemId <= 0) {
    return res.status(400).json({ error: 'Invalid vault item ID.' });
  }

  const target = db
    .prepare('SELECT site_name FROM vault_items WHERE id = ? AND user_id = ?')
    .get(itemId, req.session.user_id);

  if (!target) {
    return res.status(404).json({ error: 'Vault item not found.' });
  }

  db.prepare('DELETE FROM vault_items WHERE id = ? AND user_id = ?').run(itemId, req.session.user_id);
  const { ip } = req.client;
  logAudit(req.session.username, 'VAULT_ITEM_DELETED', `Removed credential for '${target.site_name}'.`, ip);

  return res.json({ message: `Credential for '${target.site_name}' deleted.` });
});

// ==========================================
// 8. Demo Email/SMS Inbox (for Classroom Demo)
// ==========================================
app.get('/api/demo-inbox', (req, res) => {
  const rows = db
    .prepare(
      `SELECT n.id, u.username, n.channel, n.subject, n.message, n.created_at
       FROM notifications n
       JOIN users u ON u.id = n.user_id
       ORDER BY n.id DESC
       LIMIT 10`
    )
    .all()
    .map((m) => ({ ...m, created_at: formatUtcPlus6(m.created_at) }));
  return res.json({ messages: rows });
});

// ==========================================
// 9. Fallbacks & Error Handling
// ==========================================
app.use('/api', (req, res) => {
  res.status(404).json({ error: 'API endpoint not found.' });
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error(err);
  const message =
    err.type === 'entity.parse.failed'
      ? 'Invalid JSON request body.'
      : status >= 500
        ? 'Internal server error.'
        : err.message;
  res.status(status).json({ error: message });
});

const server = app.listen(PORT, () => {
  console.log(`Vanguard Security System server running at http://localhost:${PORT}`);
});
server.on('error', (err) => {
  console.error(`Failed to start server: ${err.message}`);
  process.exitCode = 1;
});
