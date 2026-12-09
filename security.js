const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Load or create a persistent 32-byte AES-256 master key for the Password Vault
const VAULT_KEY_PATH = path.join(__dirname, '.vault.key');
function getVaultMasterKey() {
  if (process.env.VAULT_SECRET) {
    return crypto.createHash('sha256').update(process.env.VAULT_SECRET).digest();
  }
  if (fs.existsSync(VAULT_KEY_PATH)) {
    const hex = fs.readFileSync(VAULT_KEY_PATH, 'utf8').trim();
    if (/^[0-9a-f]{64}$/i.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(VAULT_KEY_PATH, key.toString('hex'), { mode: 0o600 });
  return key;
}

const VAULT_MASTER_KEY = getVaultMasterKey();

/**
 * Encrypt a plaintext vault password using AES-256-GCM.
 */
function encryptVaultPassword(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', VAULT_MASTER_KEY, iv);
  let encrypted = cipher.update(String(plaintext), 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return {
    encrypted,
    iv: iv.toString('hex'),
    authTag,
  };
}

/**
 * Decrypt an AES-256-GCM encrypted vault password.
 */
function decryptVaultPassword(encryptedHex, ivHex, authTagHex) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    VAULT_MASTER_KEY,
    Buffer.from(ivHex, 'hex')
  );
  decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
  let decrypted = decipher.update(encryptedHex, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
}

/**
 * Hash a password using scrypt with a random 16-byte salt.
 * Stored format: "<salt_hex>:<hash_hex>"
 */
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derivedKey}`;
}

/**
 * Verify a plaintext password against a stored "<salt>:<hash>" string
 * using constant-time comparison to prevent timing attacks.
 */
function verifyPassword(password, storedHash) {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const keyBuffer = Buffer.from(keyHex, 'hex');
  const derivedBuffer = crypto.scryptSync(password, salt, 64);
  if (keyBuffer.length !== derivedBuffer.length) return false;
  return crypto.timingSafeEqual(keyBuffer, derivedBuffer);
}

/**
 * Enforce strong password policy:
 * - Minimum 8 characters
 * - At least 1 uppercase letter, 1 lowercase letter, 1 number, 1 special character
 */
function validatePasswordPolicy(password) {
  const errors = [];
  if (typeof password !== 'string' || password.length < 8) {
    errors.push('Password must be at least 8 characters long.');
  }
  if (!/[A-Z]/.test(password)) {
    errors.push('Password must include at least one uppercase letter.');
  }
  if (!/[a-z]/.test(password)) {
    errors.push('Password must include at least one lowercase letter.');
  }
  if (!/[0-9]/.test(password)) {
    errors.push('Password must include at least one number.');
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    errors.push('Password must include at least one special character.');
  }
  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Generate a cryptographically secure random hex token.
 */
function generateToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

/**
 * Generate a 6-digit OTP using a cryptographically secure RNG.
 */
function generateOTP() {
  return String(crypto.randomInt(100000, 1000000));
}

/**
 * Hash short-lived tokens/OTPs with SHA-256 before storing in the database.
 */
function hashToken(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

/**
 * Parse Cookie header into a key-value object.
 */
function parseCookies(req) {
  const header = req.headers.cookie || '';
  const cookies = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

/**
 * Normalize an IP address: strip IPv6-mapped prefix and resolve loopback (::1 / 127.0.0.1)
 * to the machine's active LAN IPv4 address.
 */
function resolveIp(rawIp) {
  let ip = String(rawIp || '127.0.0.1').trim();
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  if (ip === '::1' || ip === '127.0.0.1') {
    const nets = os.networkInterfaces();
    for (const iface of Object.values(nets)) {
      for (const addr of iface || []) {
        if (addr.family === 'IPv4' && !addr.internal) {
          return addr.address;
        }
      }
    }
    return '127.0.0.1';
  }
  return ip;
}

/**
 * Extract the client's real IPv4/IPv6 address, resolving local LAN IP if on loopback.
 */
function getClientIp(req) {
  const raw =
    req.headers['cf-connecting-ip'] ||
    req.headers['x-real-ip'] ||
    req.headers['x-forwarded-for']?.split(',')[0]?.trim() ||
    req.socket?.remoteAddress ||
    '127.0.0.1';

  return resolveIp(raw);
}

/**
 * Convert SQLite UTC timestamp ("YYYY-MM-DD HH:MM:SS") to UTC+6 (Bangladesh Standard Time).
 */
function formatUtcPlus6(utcString) {
  if (!utcString) return '';
  const iso = utcString.includes('T') ? utcString : `${utcString.replace(' ', 'T')}Z`;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return utcString;
  const shifted = new Date(date.getTime() + 6 * 60 * 60 * 1000);
  return shifted.toISOString().replace('T', ' ').slice(0, 19);
}

/**
 * Derive a readable device name and a stable hash from the request User-Agent.
 */
function detectDevice(req) {
  const ua = req.headers['user-agent'] || 'Unknown Device';
  let browser = 'Unknown Browser';
  if (ua.includes('Edg/')) browser = 'Microsoft Edge';
  else if (ua.includes('Chrome/')) browser = 'Google Chrome';
  else if (ua.includes('Firefox/')) browser = 'Mozilla Firefox';
  else if (ua.includes('Safari/')) browser = 'Safari';
  else if (ua.includes('curl')) browser = 'cURL Client';

  let osName = 'Unknown OS';
  if (ua.includes('Windows')) osName = 'Windows';
  else if (ua.includes('Mac OS')) osName = 'macOS';
  else if (ua.includes('Linux')) osName = 'Linux';
  else if (ua.includes('Android')) osName = 'Android';
  else if (ua.includes('iPhone') || ua.includes('iPad')) osName = 'iOS';

  const deviceName = `${browser} on ${osName}`;
  const deviceHash = hashToken(ua);
  const ip = getClientIp(req);

  return { deviceName, deviceHash, ip, userAgent: ua };
}

/**
 * Express middleware to apply HTTP security headers (XSS, clickjacking, MIME-sniffing protection).
 */
function securityHeaders(req, res, next) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
  );
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
}

module.exports = {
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
};
