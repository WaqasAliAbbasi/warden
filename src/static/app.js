// WebAuthn needs script; everything else is the server's job. Needs Safari 18.4+, Chrome 129+ or Firefox 119+.
const main = document.querySelector('main');
const status = document.getElementById('status');
const say = (message) => { if (status) status.textContent = message; };

async function post(path, body) {
  const res = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error_description || json.error || `Request failed (${res.status})`);
  return json;
}

function supported() {
  return window.PublicKeyCredential?.parseRequestOptionsFromJSON && PublicKeyCredential.parseCreationOptionsFromJSON;
}

function explain(error) {
  if (error.name === 'NotAllowedError') return 'Cancelled, or the passkey prompt timed out. Try again.';
  if (error.name === 'InvalidStateError') return 'This device already has a passkey here.';
  return error.message;
}

function act(button, run) {
  button?.addEventListener('click', async () => {
    if (!supported()) return say('This browser is too old for passkeys. Update it, or use another device.');
    for (const b of document.querySelectorAll('button')) b.disabled = true;
    say('');
    try {
      await run();
    } catch (error) {
      say(explain(error));
      for (const b of document.querySelectorAll('button')) b.disabled = false;
    }
  });
}

if (main.dataset.page === 'consent') {
  const request = main.dataset.request;
  act(document.getElementById('approve'), async () => {
    const options = await post('/consent/start', { request });
    const credential = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey) });
    const { redirect } = await post('/consent/finish', { request, credential: credential.toJSON() });
    say('Approved. Returning…');
    location.assign(redirect);
  });
  act(document.getElementById('deny'), async () => {
    const { redirect } = await post('/consent/deny', { request });
    location.assign(redirect);
  });
}

if (main.dataset.page === 'setup') {
  act(document.getElementById('create'), async () => {
    const { ceremony, options } = await post('/setup/start', { code: document.getElementById('code').value });
    const credential = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey) });
    await post('/setup/finish', { ceremony, credential: credential.toJSON() });
    document.getElementById('create').remove();
    say('Passkey added. You can close this page.');
  });
}
