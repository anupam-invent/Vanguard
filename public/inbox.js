const inboxMessages = document.getElementById('inboxMessages');
const POLL_INTERVAL_MS = 4000;
let pollTimer = null;
let lastSignature = '';

function renderMessage(msg) {
  const box = document.createElement('div');
  box.className = 'mail-card';

  const header = document.createElement('div');
  header.className = 'mail-card-top';

  const left = document.createElement('div');
  left.className = 'mail-card-subject';

  const channelBadge = document.createElement('span');
  channelBadge.className = `badge ${msg.channel === 'SMS' ? 'badge-warn' : 'badge-user'}`;
  channelBadge.textContent = msg.channel;

  const subject = document.createElement('span');
  subject.textContent = `${msg.subject} — @${msg.username}`;

  left.append(channelBadge, subject);

  const time = document.createElement('span');
  time.className = 'muted mono';
  time.textContent = msg.created_at;

  header.append(left, time);

  const body = document.createElement('p');
  body.textContent = msg.message;

  box.append(header, body);
  return box;
}

async function loadInbox() {
  const { ok, data } = await apiGet('/api/demo-inbox');
  if (!ok) return;

  const messages = (data.messages || []).slice(0, 10);
  const signature = JSON.stringify(messages);
  if (signature === lastSignature) return;
  lastSignature = signature;

  inboxMessages.textContent = '';
  if (messages.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'No messages received yet.';
    inboxMessages.appendChild(empty);
    return;
  }

  messages.forEach((msg) => inboxMessages.appendChild(renderMessage(msg)));
}

function startPolling() {
  stopPolling();
  pollTimer = setInterval(loadInbox, POLL_INTERVAL_MS);
}

function stopPolling() {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = null;
}

document.getElementById('refreshBtn').addEventListener('click', loadInbox);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    stopPolling();
  } else {
    loadInbox();
    startPolling();
  }
});

loadInbox();
startPolling();
