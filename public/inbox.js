const inboxMessages = document.getElementById('inboxMessages');

async function loadInbox() {
  try {
    const res = await fetch('/api/demo-inbox');
    if (!res.ok) return;
    const data = await res.json();
    inboxMessages.textContent = '';

    const messages = (data.messages || []).slice(0, 10);
    if (messages.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted';
      empty.textContent = 'No messages received yet.';
      inboxMessages.appendChild(empty);
      return;
    }

    messages.forEach((msg) => {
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

      left.appendChild(channelBadge);
      left.appendChild(subject);

      const time = document.createElement('span');
      time.className = 'muted mono';
      time.textContent = msg.created_at;

      header.appendChild(left);
      header.appendChild(time);

      const body = document.createElement('p');
      body.textContent = msg.message;

      box.appendChild(header);
      box.appendChild(body);
      inboxMessages.appendChild(box);
    });
  } catch {
    // Ignore transient network errors during auto-refresh
  }
}

document.getElementById('refreshBtn').addEventListener('click', loadInbox);

loadInbox();
setInterval(loadInbox, 3000);
