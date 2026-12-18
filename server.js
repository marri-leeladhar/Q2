// Mock booking API with an idempotency layer. MODE=vulnerable | secure (env var or CLI arg).
const express = require('express');
const crypto = require('crypto');

const MODE = String(process.env.MODE || process.argv[2] || 'secure').replace('--mode=', '').toLowerCase();
if (!['vulnerable', 'secure'].includes(MODE)) { console.error('MODE must be vulnerable|secure'); process.exit(1); }
const PORT = process.env.PORT || 4000;

const app = express();
app.use(express.json());
const tokens = new Set();          // issued auth tokens
const bookings = new Map();        // id -> booking
const idemCache = new Map();       // X-Idempotency-Key -> { status, body, owner, fingerprint }
let nextId = 1;
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const log = (m) => console.log(`[server:${MODE}] ${m}`);

// ---------- AUTH ----------
function auth(req, res, next) {
  const token = (req.get('Authorization') || '').replace(/^Bearer /, '');
  if (!token || !tokens.has(token)) {
    log(`AUTH FAILED  ${req.method} ${req.originalUrl} -> 401`);
    return res.status(401).json({ error: 'Unauthorized' });
  }
  req.token = token;
  next();
}

// ---------- IDEMPOTENCY ----------
function idempotency(req, res, next) {
  const key = req.get('X-Idempotency-Key');
  if (!key) return next();
  const hit = idemCache.get(key);
  if (hit) {
    if ((req.demoMode || MODE) === 'secure') {      // auth already ran, so req.token is trustworthy here
      if (hit.owner !== sha(req.token)) return res.status(403).json({ error: 'Key belongs to another caller' });
      if (hit.fingerprint !== sha(JSON.stringify(req.body))) return res.status(422).json({ error: 'Key reused with different payload' });
    }
    log(`IDEMPOTENT REPLAY key=${key.slice(0, 12)}... -> cached ${hit.status}${req.token ? '' : '  (NO AUTH CHECKED!)'}`);
    res.set('Idempotent-Replay', 'true');
    return res.status(hit.status).json(hit.body);
  }
  const send = res.json.bind(res);                  // cache only successful responses
  res.json = (body) => {
    if (res.statusCode < 300)
      idemCache.set(key, { status: res.statusCode, body, owner: req.token ? sha(req.token) : null, fingerprint: sha(JSON.stringify(req.body)) });
    return send(body);
  };
  next();
}

// THE ORDERING DECISION: this one line is the whole vulnerability.
const putChain = MODE === 'vulnerable' ? [idempotency, auth]   // cache answers BEFORE identity is checked
                                       : [auth, idempotency];  // identity first, then cache

// ---------- ROUTES ----------
app.get('/health', (req, res) => res.json({ ok: true, mode: MODE }));

app.get('/', (req, res) => {
  res.type('html').send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Idempotency vs Authentication Demo</title>
  <style>
    :root { color-scheme: dark; font-family: Inter, Segoe UI, sans-serif; }
    body { margin: 0; background: #0b1020; color: #e9eef9; }
    main { max-width: 900px; margin: 0 auto; padding: 48px 20px; }
    h1 { margin: 0 0 8px; }
    .mode { display: inline-block; margin-bottom: 24px; padding: 8px 12px; border-radius: 999px;
      background: ${MODE === 'secure' ? '#174a35' : '#5c2432'}; color: ${MODE === 'secure' ? '#83e6b2' : '#ff9bad'}; }
    .mode-picker { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin: 20px 0; }
    .mode-card { border: 1px solid #293450; border-radius: 12px; padding: 16px; background: #151d33; }
    .mode-card h2 { margin: 0 0 8px; font-size: 18px; }
    .mode-card p { margin: 0 0 14px; color: #b9c3d9; }
    button { border: 0; border-radius: 8px; padding: 12px 18px; background: #6d63ff;
      color: white; font-weight: 700; cursor: pointer; }
    .vulnerable { background: #b84a64; } .secure { background: #24835e; }
    button:disabled { opacity: .6; cursor: wait; }
    #status { margin-top: 24px; }
    .step { background: #151d33; border: 1px solid #293450; border-radius: 10px;
      margin: 10px 0; padding: 14px 16px; display: flex; justify-content: space-between; gap: 16px; }
    .pass { border-color: #287c58; } .fail { border-color: #a84c62; }
    .badge { font-weight: 800; white-space: nowrap; }
    .pass .badge { color: #83e6b2; } .fail .badge { color: #ff9bad; }
    pre { white-space: pre-wrap; background: #080d19; border-radius: 10px; padding: 16px; }
  </style>
</head>
<body>
<main>
  <h1>Idempotency / Authentication Attack</h1>
  <div class="mode">Running server mode: ${MODE}</div>
  <p>Run the authenticated PUT, then replay it without credentials using the same idempotency key.</p>
  <div class="mode-picker">
    <div class="mode-card">
      <h2>Vulnerable</h2>
      <p>Idempotency cache runs before authentication.</p>
      <button class="vulnerable" data-mode="vulnerable">Run Vulnerable Demo</button>
    </div>
    <div class="mode-card">
      <h2>Secure</h2>
      <p>Authentication runs before the idempotency cache.</p>
      <button class="secure" data-mode="secure">Run Secure Demo</button>
    </div>
  </div>
  <section id="status"></section>
</main>
<script>
  const status = document.querySelector('#status');
  for (const run of document.querySelectorAll('[data-mode]')) {
    run.addEventListener('click', async () => {
      const mode = run.dataset.mode;
      run.disabled = true;
      status.innerHTML = '<p>Running ' + mode + ' demo...</p>';
      try {
        const response = await fetch('/demo/run', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mode })
        });
        const result = await response.json();
        status.innerHTML = '<h2>' + result.mode.toUpperCase() + ' RESULT</h2>' +
          result.steps.map(step =>
            '<div class="step ' + (step.pass ? 'pass' : 'fail') +
            '"><span>' + step.name + '</span><span class="badge">' +
            (step.pass ? 'PASS' : 'FAIL') + ' &middot; ' + step.detail + '</span></div>'
          ).join('') + '<pre>' + result.summary + '</pre>';
      } catch (error) {
        status.innerHTML = '<pre>Demo failed: ' + error.message + '</pre>';
      } finally {
        run.disabled = false;
      }
    });
  }
</script>
</body>
</html>`);
});

app.post('/demo/run', (req, res) => {
  const requestedMode = req.body && req.body.mode;
  const demoMode = ['vulnerable', 'secure'].includes(requestedMode) ? requestedMode : MODE;
  const steps = [];
  const token = crypto.randomBytes(16).toString('hex');
  tokens.add(token);
  const demoChain = demoMode === 'vulnerable' ? [idempotency, auth] : [auth, idempotency];

  const id = nextId++;
  bookings.set(id, { firstname: 'Asha', lastname: 'Rao', totalprice: 1200, depositpaid: true });

  const body = { firstname: 'Asha', lastname: 'Rao', totalprice: 1500, depositpaid: true };
  const key = crypto.createHash('sha256').update(JSON.stringify(body) + Date.now()).digest('hex');
  const headers = { 'X-Idempotency-Key': key };

  const firstStatus = authTestProxy('PUT', `/booking/${id}`, token, body, key);
  steps.push({ name: 'Authenticated PUT with idempotency key', pass: firstStatus === 200, detail: `HTTP ${firstStatus}` });

  const replayStatus = authTestProxy('PUT', `/booking/${id}`, null, body, key);
  const replayPass = replayStatus !== 200;
  steps.push({ name: 'Replay without Authorization header', pass: replayPass, detail: `HTTP ${replayStatus}` });

  const controlStatus = authTestProxy('PUT', `/booking/${id}`, null, body, crypto.randomBytes(16).toString('hex'));
  steps.push({ name: 'Control request with a fresh key', pass: controlStatus === 401, detail: `HTTP ${controlStatus}` });

  const summary = replayStatus === 200
    ? 'VULNERABILITY FOUND: the idempotency cache returned HTTP 200 without authentication.'
    : 'HARDENED: authentication blocked the replay before the idempotency cache was consulted.';

  res.json({ mode: demoMode, key, steps, summary });

  function authTestProxy(method, url, suppliedToken, payload, idempotencyKey) {
    const req = { get: (name) => name === 'Authorization'
      ? (suppliedToken ? `Bearer ${suppliedToken}` : '')
      : (name === 'X-Idempotency-Key' ? idempotencyKey : '') ,
      demoMode,
      token: undefined, body: payload, method, originalUrl: url };
    let status = 200;
    const resProxy = {
      statusCode: 200,
      status(value) { this.statusCode = value; status = value; return this; },
      set() { return this; },
      json(body) { return this; }
    };
    let index = 0;
    let stopped = false;
    const runNext = () => {
      if (stopped) return;
      if (index >= demoChain.length) return;
      const middleware = demoChain[index++];
      let advanced = false;
      middleware(req, resProxy, () => { advanced = true; runNext(); });
      if (!advanced) stopped = true;
    };
    runNext();
    if (stopped) return status;
    if (!stopped) {
      const bookingId = Number(url.split('/').pop());
      if (!bookings.has(bookingId)) return 404;
      bookings.set(bookingId, { ...bookings.get(bookingId), ...payload });
      resProxy.status(200).json({ bookingid: bookingId, booking: bookings.get(bookingId) });
      status = 200;
    }
    return status;
  }
});

app.post('/auth', (req, res) => {
  const { username, password } = req.body || {};
  if (username !== 'admin' || password !== 'password123') return res.status(401).json({ error: 'Bad credentials' });
  const token = crypto.randomBytes(16).toString('hex');
  tokens.add(token);
  res.json({ token });
});

app.post('/booking', auth, (req, res) => {
  const id = nextId++;
  bookings.set(id, { ...req.body });
  log(`POST /booking -> created id=${id}`);
  res.status(201).json({ bookingid: id, booking: bookings.get(id) });
});

app.put('/booking/:id', ...putChain, (req, res) => {
  const id = Number(req.params.id);
  if (!bookings.has(id)) return res.status(404).json({ error: 'Not found' });
  bookings.set(id, { ...bookings.get(id), ...req.body });
  log(`PUT /booking/${id} -> updated (real processing)`);
  res.status(200).json({ bookingid: id, booking: bookings.get(id) });
});

app.listen(PORT, () => log(`listening on http://localhost:${PORT}  (idempotency-vs-auth order: ${MODE === 'vulnerable' ? 'IDEMPOTENCY -> AUTH' : 'AUTH -> IDEMPOTENCY'})`));
