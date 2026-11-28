const form = document.getElementById('f');
const input = document.getElementById('url');
const err = document.getElementById('err');

window.vaulturiDesktop.getConfig().then((c) => {
  if (c && c.serverUrl) input.value = c.serverUrl;
});

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  err.textContent = '';
  const r = await window.vaulturiDesktop.setServerUrl(input.value);
  if (!r.ok) err.textContent = r.error;
});
