let csrfToken = '';
let lockoutTimer = null;

const statusAlert = document.getElementById('statusAlert');
const loginForm = document.getElementById('loginForm');
const twoFaForm = document.getElementById('twoFaForm');
const registerForm = document.getElementById('registerForm');
const recoverSection = document.getElementById('recoverSection');
const forgotForm = document.getElementById('forgotForm');
const resetForm = document.getElementById('resetForm');

function showAlert(message, type = 'error') {
  statusAlert.textContent = message;
  statusAlert.className = `alert alert-${type}`;
}

function clearAlert() {
  statusAlert.className = 'alert hidden';
  statusAlert.textContent = '';
}

async function fetchCsrfToken() {
  const res = await fetch('/api/csrf-token', { credentials: 'same-origin', cache: 'no-store' });
  const data = await res.json();
  csrfToken = data.csrfToken;
}

async function apiPost(url, body) {
  if (!csrfToken) await fetchCsrfToken();
  const res = await fetch(url, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  return { ok: res.ok, status: res.status, data };
}

// Password visibility toggles
document.querySelectorAll('.toggle-pw-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    const input = document.getElementById(btn.dataset.target);
    if (!input) return;
    input.type = input.type === 'password' ? 'text' : 'password';
  });
});

// Tab switching
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    clearAlert();

    const tab = btn.dataset.tab;
    loginForm.classList.toggle('hidden', tab !== 'login');
    twoFaForm.classList.add('hidden');
    registerForm.classList.toggle('hidden', tab !== 'register');
    recoverSection.classList.toggle('hidden', tab !== 'recover');
  });
});

// Live password policy & strength meter
const regPasswordInput = document.getElementById('regPassword');
const policyItems = document.querySelectorAll('#regPolicyList li');
const strengthBar = document.getElementById('strengthBar');

regPasswordInput.addEventListener('input', () => {
  const val = regPasswordInput.value;
  const checks = {
    len: val.length >= 8,
    upper: /[A-Z]/.test(val),
    lower: /[a-z]/.test(val),
    num: /[0-9]/.test(val),
    sym: /[^A-Za-z0-9]/.test(val),
  };

  let passed = 0;
  policyItems.forEach((li) => {
    const isOk = Boolean(checks[li.dataset.rule]);
    if (isOk) passed += 1;
    li.classList.toggle('ok', isOk);
  });

  const pct = (passed / 5) * 100;
  strengthBar.style.width = `${pct}%`;
  if (passed <= 2) strengthBar.style.backgroundColor = '#dc2626';
  else if (passed <= 4) strengthBar.style.backgroundColor = '#d97706';
  else strengthBar.style.backgroundColor = '#059669';
});

// Lockout countdown helper
function startLockoutCountdown(seconds) {
  if (lockoutTimer) clearInterval(lockoutTimer);
  let remaining = seconds;
  const btn = document.getElementById('loginSubmitBtn');
  btn.disabled = true;

  const updateText = () => {
    if (remaining <= 0) {
      clearInterval(lockoutTimer);
      btn.disabled = false;
      showAlert('Lockout expired. You may try signing in again.', 'warning');
      return;
    }
    showAlert(`Account locked after 3 failed attempts. Retry in ${remaining}s.`, 'error');
    remaining -= 1;
  };
  updateText();
  lockoutTimer = setInterval(updateText, 1000);
}

// Login submit
loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearAlert();

  const username = document.getElementById('loginUsername').value.trim();
  const password = document.getElementById('loginPassword').value;
  const { ok, data } = await apiPost('/api/login', { username, password });

  if (!ok) {
    if (data.locked && data.remainingSeconds) {
      startLockoutCountdown(data.remainingSeconds);
    } else {
      showAlert(data.error || 'Sign in failed.', 'error');
    }
    return;
  }

  if (data.requires2FA) {
    loginForm.classList.add('hidden');
    twoFaForm.classList.remove('hidden');
    showAlert(data.message, 'warning');
    return;
  }

  const nextUrl = data.isNewDevice ? '/dashboard.html?newDevice=1' : '/dashboard.html';
  window.location.href = nextUrl;
});

// 2FA submit
twoFaForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearAlert();
  const code = document.getElementById('twoFaCode').value.trim();
  const { ok, data } = await apiPost('/api/verify-2fa', { code });

  if (!ok) {
    showAlert(data.error || '2FA verification failed.', 'error');
    return;
  }

  const nextUrl = data.isNewDevice ? '/dashboard.html?newDevice=1' : '/dashboard.html';
  window.location.href = nextUrl;
});

document.getElementById('backToLoginBtn').addEventListener('click', () => {
  twoFaForm.classList.add('hidden');
  loginForm.classList.remove('hidden');
  clearAlert();
});

// Register submit
registerForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearAlert();
  const username = document.getElementById('regUsername').value.trim();
  const email = document.getElementById('regEmail').value.trim();
  const password = document.getElementById('regPassword').value;
  const enable2fa = document.getElementById('regEnable2fa').checked;

  const { ok, data } = await apiPost('/api/register', {
    username,
    email,
    password,
    enable2fa,
  });

  if (!ok) {
    showAlert(data.error || 'Registration failed.', 'error');
    return;
  }

  showAlert(data.message, 'success');
  registerForm.reset();
  strengthBar.style.width = '0%';
  policyItems.forEach((li) => li.classList.remove('ok'));
});

// Forgot password submit
forgotForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearAlert();
  const identifier = document.getElementById('forgotIdentifier').value.trim();
  const { ok, data } = await apiPost('/api/forgot-password', { identifier });

  if (!ok) {
    showAlert(data.error || 'Request failed.', 'error');
    return;
  }

  showAlert(data.message, 'success');
  resetForm.classList.remove('hidden');
});

// Reset password submit
resetForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  clearAlert();
  const identifier = document.getElementById('forgotIdentifier').value.trim();
  const code = document.getElementById('resetCode').value.trim();
  const newPassword = document.getElementById('resetNewPassword').value;

  const { ok, data } = await apiPost('/api/reset-password', {
    identifier,
    code,
    newPassword,
  });

  if (!ok) {
    showAlert(data.error || 'Reset failed.', 'error');
    return;
  }

  showAlert(data.message, 'success');
  resetForm.reset();
  resetForm.classList.add('hidden');
});

fetchCsrfToken();
