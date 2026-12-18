// Q2 attack script: POST -> PUT(+X-Idempotency-Key) -> replay PUT w/o auth within 500 ms.
const axios = require('axios');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const BASE = process.env.BASE_URL || 'http://localhost:4000';
const LOG_DIR = path.join(__dirname, 'logs');
fs.mkdirSync(LOG_DIR, { recursive: true });
const RUN_LOG = path.join(LOG_DIR, 'execution.log');
const SEC_LOG = path.join(LOG_DIR, 'security-report.log');
const http = axios.create({ baseURL: BASE, validateStatus: () => true, timeout: 5000 });

const ts = () => new Date().toISOString();
const say = (m) => { const l = `[${ts()}] ${m}`; console.log(l); fs.appendFileSync(RUN_LOG, l + '\n'); };
let failures = 0;
const check = (name, ok, detail = '') => { if (!ok) failures++; say(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  -> ' + detail : ''}`); };

function reportVulnerability(info) {
  const lines = [
    '', '#################### HIGH-RISK SECURITY VULNERABILITY ####################',
    'Title    : Authentication bypass via idempotency cache (cache checked BEFORE auth)',
    'Class    : OWASP API2:2023 Broken Authentication / CWE-287 Improper Authentication',
    `Endpoint : PUT /booking/${info.id}`,
    `Evidence : request WITHOUT Authorization header returned HTTP ${info.status} (expected 401/403)`,
    `Key      : X-Idempotency-Key=${info.key}`,
    `Replay   : Idempotent-Replay header = ${info.replayHeader}   gap since first call = ${info.gapMs.toFixed(0)} ms`,
    'Impact   : anyone who learns or guesses a valid idempotency key can replay a privileged',
    '           response with no credentials; key leakage via logs/proxies = auth bypass.',
    'Fix      : run authentication/authorization BEFORE the idempotency lookup, and bind the',
    '           cached entry to the caller identity + payload fingerprint.',
    '###########################################################################', '',
  ];
  for (const l of lines) { console.log(l); fs.appendFileSync(RUN_LOG, l + '\n'); fs.appendFileSync(SEC_LOG, l + '\n'); }
}

(async () => {
  const { data: health } = await http.get('/health');
  say(`=== Q2 attack run against server MODE=${health.mode} (${BASE}) ===`);

  // 0. authenticate
  const authRes = await http.post('/auth', { username: 'admin', password: 'password123' });
  const token = authRes.data.token;
  check('obtained auth token', authRes.status === 200 && !!token);

  // 1. POST: create booking wrapper, extract id (chaining)
  const created = await http.post('/booking', { firstname: 'Asha', lastname: 'Rao', totalprice: 1200, depositpaid: true },
    { headers: { Authorization: `Bearer ${token}` } });
  const id = created.data.bookingid;
  check('POST /booking created', created.status === 201 && Number.isInteger(id), `id=${id}`);

  // 2. compute key = SHA-256(raw body + current timestamp)  (raw string is built ONCE and reused byte-for-byte)
  const rawBody = JSON.stringify({ firstname: 'Asha', lastname: 'Rao', totalprice: 1500, depositpaid: true });
  const key = crypto.createHash('sha256').update(rawBody + Date.now()).digest('hex');
  say(`computed X-Idempotency-Key = ${key}`);

  // 3. authenticated PUT with key
  const headers = { 'Content-Type': 'application/json', 'X-Idempotency-Key': key };
  const first = await http.put(`/booking/${id}`, rawBody, { headers: { ...headers, Authorization: `Bearer ${token}` } });
  const t1 = performance.now();
  check('1st PUT (auth + key) -> 200', first.status === 200, `status=${first.status}`);

  // 4. SECURITY PIVOT: identical body + identical key, token STRIPPED, within 500 ms
  const second = await http.put(`/booking/${id}`, rawBody, { headers });      // no Authorization header
  const gapMs = performance.now() - t1;
  say(`2nd PUT (NO token) -> HTTP ${second.status}  Idempotent-Replay=${second.headers['idempotent-replay'] || 'no'}  gap=${gapMs.toFixed(0)} ms`);
  check('replay sent within 500 ms of first completion', gapMs < 500, `${gapMs.toFixed(0)} ms`);

  // 5. assertion layer
  if (second.status === 200) {
    check('unauthenticated replay rejected with 401/403', false, 'got 200 OK');
    reportVulnerability({ id, key, status: second.status, replayHeader: second.headers['idempotent-replay'] || 'no', gapMs });
  } else {
    check('unauthenticated replay rejected with 401/403', [401, 403].includes(second.status), `status=${second.status}`);
  }

  // control: no auth + NEW key must be 401 in both modes (proves auth itself works; only the cache path leaks)
  const control = await http.put(`/booking/${id}`, rawBody, { headers: { ...headers, 'X-Idempotency-Key': crypto.randomBytes(16).toString('hex') } });
  check('control: no auth + fresh key -> 401', control.status === 401, `status=${control.status}`);

  say(failures ? `RESULT: ${failures} check(s) FAILED  (exit 1)` : 'RESULT: all checks passed  (exit 0)');
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error('Script error:', e.message); process.exit(2); });
