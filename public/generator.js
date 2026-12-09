const landGenLen = document.getElementById('landGenLen');
const landGenOutput = document.getElementById('landGenOutput');
const landGenCopy = document.getElementById('landGenCopy');

function renderLandingPassword() {
  const length = Number(landGenLen.value) || 16;
  document.getElementById('landGenLenVal').textContent = `${length}`;
  landGenOutput.textContent = generatePassword({
    length,
    upper: document.getElementById('landGenUpper').checked,
    lower: document.getElementById('landGenLower').checked,
    numbers: document.getElementById('landGenNum').checked,
    symbols: document.getElementById('landGenSym').checked,
  });
}

landGenLen.addEventListener('input', renderLandingPassword);
['landGenUpper', 'landGenLower', 'landGenNum', 'landGenSym'].forEach((id) => {
  document.getElementById(id).addEventListener('change', renderLandingPassword);
});
document.getElementById('landGenRegen').addEventListener('click', renderLandingPassword);

landGenCopy.addEventListener('click', (e) => {
  copyTextWithFeedback(landGenOutput.textContent, e.currentTarget);
});

renderLandingPassword();
