// Shared cryptographic password generation and clipboard helpers.
const PASSWORD_SETS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{}',
};

function secureRandomInt(max) {
  const buffer = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / max) * max;
  let value;
  do {
    window.crypto.getRandomValues(buffer);
    value = buffer[0];
  } while (value >= limit);
  return value % max;
}

/**
 * Generate a password from the selected character classes.
 * Guarantees at least one character from every selected class.
 */
function generatePassword({ length = 16, upper = true, lower = true, numbers = true, symbols = true } = {}) {
  const sets = [
    upper && PASSWORD_SETS.upper,
    lower && PASSWORD_SETS.lower,
    numbers && PASSWORD_SETS.numbers,
    symbols && PASSWORD_SETS.symbols,
  ].filter(Boolean);
  if (sets.length === 0) sets.push(PASSWORD_SETS.lower + PASSWORD_SETS.numbers);

  const target = Math.max(sets.length, Math.min(64, Number(length) || 16));
  const pool = sets.join('');
  const chars = sets.map((set) => set[secureRandomInt(set.length)]);
  while (chars.length < target) chars.push(pool[secureRandomInt(pool.length)]);

  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = secureRandomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

async function copyTextWithFeedback(text, btn, onError) {
  const original = btn.textContent;
  let copied = true;
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied!';
  } catch {
    copied = false;
    btn.textContent = 'Failed';
    if (onError) onError();
  }
  setTimeout(() => {
    btn.textContent = original;
  }, 1400);
  return copied;
}
