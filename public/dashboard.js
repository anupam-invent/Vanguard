let csrfToken = '';
let currentUser = null;
let activeView = 'overview';
let activeCategory = 'all';
let lastLogs = [];

const dashAlert = document.getElementById('dashAlert');

const VIEW_META = {
  overview: ['Security Console', 'Monitor access, sessions, and authentication events'],
  vault: ['Password Vault', 'AES-256-GCM encrypted credential storage & password generator'],
  users: ['Users & Access', 'Create accounts, manage roles, and unlock locked users'],
  logs: ['Audit Logs', 'Filter security events and export compliance CSV reports'],
  security: ['Sessions & Password', 'Manage 2FA, password updates, and active devices'],
};

let dashAlertTimer = null;

function showDashAlert(msg, type = 'success') {
  if (dashAlertTimer) clearTimeout(dashAlertTimer);
  dashAlert.textContent = msg;
  dashAlert.className = `alert alert-${type}`;
  dashAlertTimer = setTimeout(() => {
    dashAlert.className = 'alert hidden';
    dashAlert.textContent = '';
  }, 5000);
}

async function apiPost(url, body = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(body),
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = { error: `Unexpected server response (HTTP ${res.status}). Restart the server if you recently updated code.` };
  }
  return { ok: res.ok, status: res.status, data };
}

function createBadge(text, cls) {
  const span = document.createElement('span');
  span.className = `badge ${cls}`;
  span.textContent = text;
  return span;
}

function switchView(view) {
  activeView = view;
  const isAdmin = currentUser && currentUser.role === 'admin';
  if (view === 'users' && !isAdmin) view = 'overview';

  document.querySelectorAll('#sidebarNav .nav-link').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });

  const [title, sub] = VIEW_META[view] || VIEW_META.overview;
  document.getElementById('viewTitle').textContent = title;
  document.getElementById('viewSubtitle').textContent = sub;

  document.getElementById('kpiStrip').classList.toggle('hidden', view !== 'overview');
  document
    .getElementById('adminSection')
    .classList.toggle('hidden', !isAdmin || (view !== 'overview' && view !== 'users'));
  document
    .getElementById('logsSection')
    .classList.toggle('hidden', view !== 'overview' && view !== 'logs');
  document
    .getElementById('securitySection')
    .classList.toggle('hidden', view !== 'security');
  document
    .getElementById('vaultSection')
    .classList.toggle('hidden', view !== 'vault');
}

const appSidebar = document.getElementById('appSidebar');
const sidebarBackdrop = document.getElementById('sidebarBackdrop');
const mobileMenuBtn = document.getElementById('mobileMenuBtn');
const closeSidebarBtn = document.getElementById('closeSidebarBtn');

function setMobileMenu(open) {
  appSidebar.classList.toggle('open', open);
  sidebarBackdrop.classList.toggle('hidden', !open);
  mobileMenuBtn.setAttribute('aria-expanded', String(open));
}

mobileMenuBtn.addEventListener('click', () => setMobileMenu(true));
closeSidebarBtn.addEventListener('click', () => setMobileMenu(false));
sidebarBackdrop.addEventListener('click', () => setMobileMenu(false));

document.querySelectorAll('#sidebarNav .nav-link').forEach((btn) => {
  btn.addEventListener('click', () => {
    switchView(btn.dataset.view);
    setMobileMenu(false);
  });
});

async function loadProfile() {
  const res = await fetch('/api/me');
  if (res.status === 401) {
    window.location.href = '/auth.html';
    return;
  }
  const data = await res.json();
  csrfToken = data.csrfToken;
  currentUser = data.user;

  document.getElementById('welcomeUser').textContent = `@${currentUser.username}`;
  document.getElementById('userAvatar').textContent = currentUser.username.charAt(0).toUpperCase();

  const roleBadge = document.getElementById('roleBadge');
  roleBadge.textContent = currentUser.role.toUpperCase();
  roleBadge.className = `badge ${currentUser.role === 'admin' ? 'badge-admin' : 'badge-user'}`;

  document.getElementById('kpi2fa').textContent = currentUser.twoFactorEnabled ? 'Enabled' : 'Disabled';
  document.getElementById('kpiSessions').textContent = String((data.sessions || []).length);
  document.getElementById('kpiDevices').textContent = String((data.devices || []).length);

  document.getElementById('twoFaStatusText').textContent = currentUser.twoFactorEnabled
    ? 'Two-Factor Authentication is currently ENABLED.'
    : 'Two-Factor Authentication is currently DISABLED.';

  document.getElementById('toggle2faBtn').textContent = currentUser.twoFactorEnabled
    ? '2FA ON'
    : '2FA OFF';

  const isAdmin = currentUser.role === 'admin';
  document.getElementById('navUsersLink').classList.toggle('hidden', !isAdmin);

  renderSessions(data.sessions);
  renderDevices(data.devices);
  renderNotifications(data.notifications);
  switchView(activeView);
  const q = document.getElementById('searchInput').value.trim();
  await runSearch(q);
  await loadVault(q);
}

function renderSessions(sessions) {
  const container = document.getElementById('sessionsList');
  container.textContent = '';
  sessions.forEach((s) => {
    const item = document.createElement('div');
    item.className = 'list-item list-item-row';

    const info = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = s.device_name + (s.isCurrent ? ' (Current)' : '');
    const meta = document.createElement('div');
    meta.className = 'muted mono';
    meta.textContent = `${s.ip_address} • ${s.created_at}`;
    info.appendChild(title);
    info.appendChild(meta);

    item.appendChild(info);

    if (!s.isCurrent) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-danger btn-sm';
      btn.textContent = 'Revoke';
      btn.addEventListener('click', async () => {
        await apiPost('/api/revoke-session', { tokenPrefix: s.tokenPrefix });
        loadProfile();
      });
      item.appendChild(btn);
    }
    container.appendChild(item);
  });
}

function renderDevices(devices) {
  const container = document.getElementById('devicesList');
  container.textContent = '';
  devices.forEach((d) => {
    const item = document.createElement('div');
    item.className = 'list-item';
    const title = document.createElement('strong');
    title.textContent = d.device_name;
    const meta = document.createElement('div');
    meta.className = 'muted mono';
    meta.textContent = `${d.ip_address} • Last seen: ${d.last_seen}`;
    item.appendChild(title);
    item.appendChild(meta);
    container.appendChild(item);
  });
}

function renderNotificationItems(container, notifications) {
  container.textContent = '';
  if (!notifications || notifications.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'No notifications yet.';
    container.appendChild(empty);
    return;
  }
  notifications.slice(0, 5).forEach((n) => {
    const item = document.createElement('div');
    item.className = 'list-item';
    const header = document.createElement('div');
    header.className = 'list-item-row';

    const title = document.createElement('strong');
    title.textContent = n.subject;
    const meta = document.createElement('span');
    meta.className = 'muted mono';
    meta.textContent = n.created_at;

    header.appendChild(title);
    header.appendChild(meta);

    const body = document.createElement('p');
    body.textContent = n.message;

    item.appendChild(header);
    item.appendChild(body);
    container.appendChild(item);
  });
}

function renderNotifications(notifications) {
  const list = (notifications || []).slice(0, 5);
  renderNotificationItems(document.getElementById('notificationsList'), list);
  renderNotificationItems(document.getElementById('notifPopoverList'), list);
}

async function runSearch(query) {
  const url = `/api/dashboard/search?q=${encodeURIComponent(query)}&category=${encodeURIComponent(activeCategory)}`;
  const res = await fetch(url);
  if (!res.ok) return;
  const data = await res.json();

  if (data.role === 'admin' && data.users) {
    document.getElementById('usersCountLabel').textContent = `${data.users.length} account(s)`;
    const tbody = document.getElementById('usersTableBody');
    tbody.textContent = '';
    data.users.forEach((u, index) => {
      const tr = document.createElement('tr');

      const tdId = document.createElement('td');
      tdId.className = 'mono';
      tdId.textContent = String(index + 1);
      const tdUser = document.createElement('td');
      tdUser.textContent = u.username;
      const tdEmail = document.createElement('td');
      tdEmail.textContent = u.email;
      const tdRole = document.createElement('td');
      tdRole.appendChild(createBadge(u.role, u.role === 'admin' ? 'badge-admin' : 'badge-user'));
      const td2fa = document.createElement('td');
      td2fa.appendChild(
        createBadge(u.two_factor_enabled ? 'ON' : 'OFF', u.two_factor_enabled ? 'badge-ok' : 'badge-warn')
      );

      const tdStatus = document.createElement('td');
      tdStatus.appendChild(
        u.isLocked ? createBadge('Locked', 'badge-danger') : createBadge('Active', 'badge-ok')
      );

      const tdAction = document.createElement('td');
      const actionGroup = document.createElement('div');
      actionGroup.className = 'table-actions';

      if (u.isLocked) {
        const unlockBtn = document.createElement('button');
        unlockBtn.type = 'button';
        unlockBtn.className = 'btn btn-secondary btn-sm';
        unlockBtn.textContent = 'Unlock';
        unlockBtn.addEventListener('click', async () => {
          const result = await apiPost('/api/admin/unlock', { userId: u.id });
          if (result.ok) {
            showDashAlert(result.data.message, 'success');
            runSearch(document.getElementById('searchInput').value.trim());
          }
        });
        actionGroup.appendChild(unlockBtn);
      }

      if (currentUser && u.id !== currentUser.id) {
        const roleBtn = document.createElement('button');
        roleBtn.type = 'button';
        roleBtn.className = 'btn btn-secondary btn-sm';
        roleBtn.textContent = u.role === 'admin' ? 'Make User' : 'Make Admin';
        roleBtn.addEventListener('click', async () => {
          const result = await apiPost('/api/admin/toggle-role', { userId: u.id });
          if (result.ok) {
            showDashAlert(result.data.message, 'success');
            runSearch(document.getElementById('searchInput').value.trim());
          } else {
            showDashAlert(result.data.error || 'Role update failed.', 'error');
          }
        });
        actionGroup.appendChild(roleBtn);

        const deleteBtn = document.createElement('button');
        deleteBtn.type = 'button';
        deleteBtn.className = 'btn btn-danger btn-sm';
        deleteBtn.textContent = 'Delete';
        deleteBtn.addEventListener('click', async () => {
          if (!confirm(`Are you sure you want to delete user "${u.username}"?`)) return;
          const result = await apiPost('/api/admin/delete-user', { userId: u.id });
          if (result.ok) {
            showDashAlert(result.data.message, 'success');
            runSearch(document.getElementById('searchInput').value.trim());
          } else {
            showDashAlert(result.data.error || 'Failed to delete user.', 'error');
          }
        });
        actionGroup.appendChild(deleteBtn);
      }

      if (actionGroup.children.length > 0) {
        tdAction.appendChild(actionGroup);
      } else {
        tdAction.textContent = '—';
      }

      tr.append(tdId, tdUser, tdEmail, tdRole, td2fa, tdStatus, tdAction);
      tbody.appendChild(tr);
    });
  }

  lastLogs = (data.logs || []).slice(0, 10);

  const logsBody = document.getElementById('logsTableBody');
  logsBody.textContent = '';
  lastLogs.forEach((log) => {
    const tr = document.createElement('tr');
    const tdTime = document.createElement('td');
    tdTime.className = 'mono';
    tdTime.textContent = log.created_at;
    const tdUser = document.createElement('td');
    tdUser.textContent = log.username;
    const tdEvent = document.createElement('td');
    const isDanger =
      log.event_type.includes('FAILED') ||
      log.event_type.includes('LOCKED') ||
      log.event_type.includes('BLOCKED');
    tdEvent.appendChild(createBadge(log.event_type, isDanger ? 'badge-danger' : 'badge-ok'));
    const tdDetails = document.createElement('td');
    tdDetails.textContent = log.details;
    const tdIp = document.createElement('td');
    tdIp.className = 'mono';
    tdIp.textContent = log.ip_address;

    tr.append(tdTime, tdUser, tdEvent, tdDetails, tdIp);
    logsBody.appendChild(tr);
  });
}

// Notification Bell Popover
const notifBellBtn = document.getElementById('notifBellBtn');
const notifPopover = document.getElementById('notifPopover');

notifBellBtn.addEventListener('click', (e) => {
  e.stopPropagation();
  const willOpen = notifPopover.classList.contains('hidden');
  notifPopover.classList.toggle('hidden', !willOpen);
  notifBellBtn.setAttribute('aria-expanded', String(willOpen));
});

document.addEventListener('click', (e) => {
  if (!notifPopover.contains(e.target) && e.target !== notifBellBtn) {
    notifPopover.classList.add('hidden');
    notifBellBtn.setAttribute('aria-expanded', 'false');
  }
});

// Search & Filter Pills
document.getElementById('searchForm').addEventListener('submit', (e) => {
  e.preventDefault();
  const q = document.getElementById('searchInput').value.trim();
  runSearch(q);
  loadVault(q);
});

document.getElementById('searchInput').addEventListener('input', (e) => {
  const q = e.target.value.trim();
  runSearch(q);
  loadVault(q);
});

document.querySelectorAll('.filter-pill').forEach((pill) => {
  pill.addEventListener('click', () => {
    document.querySelectorAll('.filter-pill').forEach((p) => p.classList.remove('active'));
    pill.classList.add('active');
    activeCategory = pill.dataset.category;
    runSearch(document.getElementById('searchInput').value.trim());
  });
});

// Export CSV
document.getElementById('exportCsvBtn').addEventListener('click', () => {
  const headers = ['Time (UTC+6)', 'Username', 'Event', 'Details', 'IP Address'];
  const escapeCsv = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const rows = [
    headers.join(','),
    ...lastLogs.map((l) =>
      [l.created_at, l.username, l.event_type, l.details, l.ip_address].map(escapeCsv).join(',')
    ),
  ];
  const blob = new Blob([rows.join('\n')], { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = 'vanguard-audit-logs.csv';
  link.click();
  URL.revokeObjectURL(link.href);
});

// Admin: Create User
document.getElementById('toggleCreateUserBtn').addEventListener('click', () => {
  document.getElementById('createUserForm').classList.toggle('hidden');
});

document.getElementById('createUserForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = document.getElementById('newUserUsername').value.trim();
  const email = document.getElementById('newUserEmail').value.trim();
  const password = document.getElementById('newUserPassword').value;
  const role = document.getElementById('newUserRole').value;

  const { ok, data } = await apiPost('/api/admin/create-user', {
    username,
    email,
    password,
    role,
  });
  if (ok) {
    showDashAlert(data.message, 'success');
    e.target.reset();
    e.target.classList.add('hidden');
    runSearch(document.getElementById('searchInput').value.trim());
  } else {
    showDashAlert(data.error || 'Could not create user.', 'error');
  }
});

// Change Password
document.getElementById('changePasswordForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const currentPassword = document.getElementById('curPw').value;
  const newPassword = document.getElementById('newPw').value;

  const { ok, data } = await apiPost('/api/change-password', { currentPassword, newPassword });
  if (ok) {
    showDashAlert(data.message, 'success');
    e.target.reset();
    loadProfile();
  } else {
    showDashAlert(data.error || 'Password update failed.', 'error');
  }
});

// ==========================================
// Password Generator & Encrypted Vault
// ==========================================
async function copyTextWithFeedback(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const orig = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => {
      btn.textContent = orig;
    }, 1400);
  } catch {
    showDashAlert('Clipboard access denied by browser.', 'error');
  }
}

function generateStrongPassword() {
  const length = Number(document.getElementById('genLength').value) || 16;
  document.getElementById('genLengthLabel').textContent = `${length} chars`;

  let charset = '';
  if (document.getElementById('genUpper').checked) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (document.getElementById('genLower').checked) charset += 'abcdefghijklmnopqrstuvwxyz';
  if (document.getElementById('genNumbers').checked) charset += '0123456789';
  if (document.getElementById('genSymbols').checked) charset += '!@#$%^&*()-_=+[]{}';

  if (!charset) {
    charset = 'abcdefghijklmnopqrstuvwxyz0123456789';
    document.getElementById('genLower').checked = true;
  }

  const arr = new Uint32Array(length);
  window.crypto.getRandomValues(arr);
  let pw = '';
  for (let i = 0; i < length; i++) {
    pw += charset[arr[i] % charset.length];
  }
  document.getElementById('genPasswordDisplay').textContent = pw;
  return pw;
}

document.getElementById('genLength').addEventListener('input', generateStrongPassword);
['genUpper', 'genLower', 'genNumbers', 'genSymbols'].forEach((id) => {
  document.getElementById(id).addEventListener('change', generateStrongPassword);
});
document.getElementById('regenPwBtn').addEventListener('click', generateStrongPassword);

document.getElementById('copyGenPwBtn').addEventListener('click', (e) => {
  const pw = document.getElementById('genPasswordDisplay').textContent;
  copyTextWithFeedback(pw, e.currentTarget);
});

document.getElementById('useGenPwBtn').addEventListener('click', () => {
  const pw = document.getElementById('genPasswordDisplay').textContent;
  document.getElementById('vaultPass').value = pw;
});

document.getElementById('toggleVaultFormPw').addEventListener('click', () => {
  const inp = document.getElementById('vaultPass');
  inp.type = inp.type === 'password' ? 'text' : 'password';
});

async function loadVault(query = '') {
  const res = await fetch(`/api/vault?q=${encodeURIComponent(query)}`);
  if (!res.ok) return;
  const data = await res.json();
  const items = data.items || [];

  if (!query) {
    document.getElementById('kpiVault').textContent = String(items.length);
  }
  document.getElementById('vaultCountLabel').textContent = `${items.length} item(s)`;
  document.getElementById('vaultEmptyState').classList.toggle('hidden', items.length > 0);
  document.getElementById('vaultTableWrap').classList.toggle('hidden', items.length === 0);

  const tbody = document.getElementById('vaultTableBody');
  tbody.textContent = '';

  items.forEach((item) => {
    const tr = document.createElement('tr');

    const tdSite = document.createElement('td');
    const siteStrong = document.createElement('strong');
    siteStrong.textContent = item.siteName;
    tdSite.appendChild(siteStrong);

    const tdUser = document.createElement('td');
    tdUser.textContent = item.loginIdentifier;

    const tdPass = document.createElement('td');
    const pwSpan = document.createElement('span');
    pwSpan.className = 'mono';
    pwSpan.textContent = '••••••••••••';
    tdPass.appendChild(pwSpan);

    const tdNotes = document.createElement('td');
    tdNotes.className = 'muted';
    tdNotes.textContent = item.notes || '—';

    const tdTime = document.createElement('td');
    tdTime.className = 'mono';
    tdTime.textContent = item.createdAt;

    const tdAction = document.createElement('td');
    const actions = document.createElement('div');
    actions.className = 'table-actions';

    let revealed = false;
    const showBtn = document.createElement('button');
    showBtn.type = 'button';
    showBtn.className = 'btn btn-secondary btn-sm';
    showBtn.textContent = 'Show';
    showBtn.addEventListener('click', () => {
      revealed = !revealed;
      pwSpan.textContent = revealed ? item.password : '••••••••••••';
      showBtn.textContent = revealed ? 'Hide' : 'Show';
    });

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'btn btn-secondary btn-sm';
    copyBtn.textContent = 'Copy';
    copyBtn.addEventListener('click', () => copyTextWithFeedback(item.password, copyBtn));

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn btn-danger btn-sm';
    delBtn.textContent = 'Delete';
    delBtn.addEventListener('click', async () => {
      if (!confirm(`Delete saved credential for "${item.siteName}"?`)) return;
      const result = await apiPost('/api/vault/delete', { itemId: item.id });
      if (result.ok) {
        showDashAlert(result.data.message, 'success');
        loadVault(document.getElementById('searchInput').value.trim());
        runSearch(document.getElementById('searchInput').value.trim());
      }
    });

    actions.append(showBtn, copyBtn, delBtn);
    tdAction.appendChild(actions);

    tr.append(tdSite, tdUser, tdPass, tdNotes, tdTime, tdAction);
    tbody.appendChild(tr);
  });
}

document.getElementById('vaultForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const siteName = document.getElementById('vaultSite').value.trim();
  const loginIdentifier = document.getElementById('vaultUser').value.trim();
  const password = document.getElementById('vaultPass').value;
  const notes = document.getElementById('vaultNotes').value.trim();

  const { ok, data } = await apiPost('/api/vault', {
    siteName,
    loginIdentifier,
    password,
    notes,
  });
  if (ok) {
    showDashAlert(data.message, 'success');
    e.target.reset();
    loadVault(document.getElementById('searchInput').value.trim());
    runSearch(document.getElementById('searchInput').value.trim());
  } else {
    showDashAlert(data.error || 'Could not save credential.', 'error');
  }
});

generateStrongPassword();

document.getElementById('toggle2faBtn').addEventListener('click', async () => {
  const { ok, data } = await apiPost('/api/toggle-2fa');
  if (ok) {
    showDashAlert(data.message, 'success');
    loadProfile();
  }
});

document.getElementById('logoutBtn').addEventListener('click', async () => {
  await apiPost('/api/logout');
  window.location.href = '/auth.html';
});

if (new URLSearchParams(window.location.search).get('newDevice') === '1') {
  showDashAlert(
    'New device login detected! A security alert has been sent to your registered Email and SMS.',
    'warning'
  );
  window.history.replaceState({}, '', '/dashboard.html');
}

loadProfile();
