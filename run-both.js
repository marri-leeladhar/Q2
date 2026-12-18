// One command: start server in each mode, run the attack, stop server, summarise.
const { spawn, spawnSync } = require('child_process');
const axios = require('axios');
const fs = require('fs');

async function waitUp() {
  for (let i = 0; i < 50; i++) {
    try { await axios.get('http://localhost:4000/health'); return; }
    catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  throw new Error('server did not start on :4000 (port busy?)');
}
(async () => {
  fs.rmSync('logs', { recursive: true, force: true });
  const exit = {};
  for (const mode of ['vulnerable', 'secure']) {
    console.log(`\n==================== MODE=${mode} ====================`);
    const srv = spawn(process.execPath, ['server.js'], { env: { ...process.env, MODE: mode }, stdio: 'inherit' });
    await waitUp();
    exit[mode] = spawnSync(process.execPath, ['attack-test.js'], { stdio: 'inherit' }).status;
    srv.kill();
    await new Promise((r) => setTimeout(r, 300));
  }
  const ok = exit.vulnerable === 1 && exit.secure === 0;
  console.log(`\nSUMMARY  vulnerable -> exit ${exit.vulnerable} (1 = vulnerability found)   secure -> exit ${exit.secure} (0 = hardened)`);
  console.log(ok ? 'EXPECTED BEHAVIOUR CONFIRMED: attack succeeds in vulnerable mode, blocked in secure mode.' : 'UNEXPECTED RESULT - investigate.');
  process.exit(ok ? 0 : 1);
})();
