// Shared JSON API client: handles CSRF tokens, cookies, and error responses.
let csrfToken = '';

function setCsrfToken(token) {
  csrfToken = token || '';
}

async function fetchCsrfToken() {
  try {
    const res = await fetch('/api/csrf-token', { credentials: 'same-origin', cache: 'no-store' });
    if (!res.ok) return '';
    const data = await res.json();
    csrfToken = data.csrfToken || '';
  } catch {
    csrfToken = '';
  }
  return csrfToken;
}

async function apiRequest(url, options = {}) {
  try {
    const res = await fetch(url, { credentials: 'same-origin', ...options });
    let data;
    try {
      data = await res.json();
    } catch {
      data = { error: `Unexpected server response (HTTP ${res.status}).` };
    }
    return { ok: res.ok, status: res.status, data };
  } catch {
    return { ok: false, status: 0, data: { error: 'Network error. Is the server running?' } };
  }
}

function apiGet(url) {
  return apiRequest(url);
}

async function apiPost(url, body = {}) {
  if (!csrfToken) await fetchCsrfToken();
  if (!csrfToken) {
    return { ok: false, status: 0, data: { error: 'Could not obtain a CSRF token.' } };
  }
  return apiRequest(url, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify(body),
  });
}
