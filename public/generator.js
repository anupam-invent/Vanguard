function generateLandingPassword() {
  const len = Number(document.getElementById('landGenLen').value) || 16;
  document.getElementById('landGenLenVal').textContent = `${len}`;

  let charset = '';
  if (document.getElementById('landGenUpper').checked) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (document.getElementById('landGenLower').checked) charset += 'abcdefghijklmnopqrstuvwxyz';
  if (document.getElementById('landGenNum').checked) charset += '0123456789';
  if (document.getElementById('landGenSym').checked) charset += '!@#$%^&*()-_=+[]{}';

  if (!charset) {
    charset = 'abcdefghijklmnopqrstuvwxyz0123456789';
    document.getElementById('landGenLower').checked = true;
  }

  const arr = new Uint32Array(len);
  window.crypto.getRandomValues(arr);
  let out = '';
  for (let i = 0; i < len; i++) {
    out += charset[arr[i] % charset.length];
  }
  document.getElementById('landGenOutput').textContent = out;
}

document.getElementById('landGenLen').addEventListener('input', generateLandingPassword);
['landGenUpper', 'landGenLower', 'landGenNum', 'landGenSym'].forEach((id) => {
  document.getElementById(id).addEventListener('change', generateLandingPassword);
});
document.getElementById('landGenRegen').addEventListener('click', generateLandingPassword);

document.getElementById('landGenCopy').addEventListener('click', async (e) => {
  const btn = e.currentTarget;
  const text = document.getElementById('landGenOutput').textContent;
  try {
    await navigator.clipboard.writeText(text);
    const orig = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(() => {
      btn.textContent = orig;
    }, 1400);
  } catch {
    btn.textContent = 'Failed';
  }
});

generateLandingPassword();
