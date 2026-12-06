// Scene 7 of the ct-wrap demo (docs/ct-wrap/demo-drehbuch.md): the browser path, recorded as
// a Playwright video. Started by demo-aufnahme.sh, which sets the environment.
//
// Real processes only: the reference web application of ct-agent (wasm/tests/webapp/app.py,
// an ordinary cookie-login application that knows nothing about ct-wrap), `ct-agent expose
// --web` of the binary under test, and Chromium. The page is not touched by this script
// beyond what a person does: open the link, type, click, reload.
//
// Standard output: the facts of the take, one "ok ..." or "RED ..." line per check.
import { spawn, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdirSync, readdirSync, renameSync, rmSync } from 'node:fs';
import https from 'node:https';
import path from 'node:path';

const env = process.env;
const need = (k) => env[k] || (console.error('demo-browser.mjs: ' + k + ' is not set'), process.exit(64));
const [tests, agent, bundle, video, work] = ['DEMO_TESTS', 'DEMO_AGENT', 'DEMO_BUNDLE', 'DEMO_VIDEO', 'DEMO_WORK'].map(need);
const [appPort, webPort] = [Number(need('DEMO_APP_PORT')), Number(need('DEMO_WEB_PORT'))];
const pace = Number(env.DEMO_PACE ?? 1);
const { chromium } = createRequire(path.join(tests, 'package.json'))('playwright-core');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms * pace));
const poll = async (what, f, ms = 20000) => {
  const end = Date.now() + ms;
  for (;;) {
    if (await f()) return;
    if (Date.now() > end) throw new Error('timeout: ' + what);
    await new Promise((r) => setTimeout(r, 100));
  }
};
let red = 0;
const check = (text, good) => {
  console.log((good ? 'ok  ' : 'RED ') + text);
  if (!good) red = 1;
};

rmSync(work, { recursive: true, force: true });
mkdirSync(path.join(work, 'video'), { recursive: true });
const state = path.join(work, 'state');
const agentEnv = { PATH: env.PATH, HOME: work, CT_AGENT_STATE_DIR: state };
const name = 'web' + appPort;
const origin = 'https://127.0.0.1:' + webPort;
const children = [];
const stopAll = () => children.forEach((c) => c.kill('SIGKILL'));
process.on('exit', stopAll);

const app = spawn('python3', [path.join(tests, 'webapp', 'app.py'), String(appPort)], { stdio: 'ignore' });
children.push(app);
// The entrance speaks TLS 1.3 with X25519MLKEM768 only. The testbed has no public name, so its
// certificate is self-signed and Chromium is told to accept it; on a real host it is the
// certificate of the provider's domain.
const [cert, key] = [path.join(work, 'cert.pem'), path.join(work, 'key.pem')];
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=127.0.0.1',
  '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], { stdio: 'pipe' });
const status = (p) =>
  new Promise((resolve) => {
    https.get(origin + p, { rejectUnauthorized: false, ecdhCurve: 'X25519MLKEM768' }, (r) => (r.resume(), resolve(r.statusCode))).on('error', () => resolve(0));
  });
const expose = spawn(agent, ['expose', '--web', String(appPort), '--web-listen', '127.0.0.1:' + webPort, '--web-bundle', bundle, '--web-tls-cert', cert, '--web-tls-key', key, '--web-origin', origin], { env: agentEnv, stdio: ['ignore', 'pipe', 'pipe'] });
children.push(expose);
let [out, err] = ['', ''];
expose.stdout.on('data', (c) => (out += c));
expose.stderr.on('data', (c) => (err += c));

let browser;
try {
  await poll('the invite code of expose --web: ' + err, () => /^ctw1-\S+\n/m.test(out));
  const code = out.match(/^ctw1-\S+/m)[0];
  console.log('recorded ' + new Date().toISOString() + ', ' + execFileSync(agent, ['--version']).toString().trim());
  const outside = await status('/api/whoami');
  check('outside the tunnel the application answers nothing (HTTP ' + outside + ' on /api/whoami)', outside === 503);

  browser = await chromium.launch({ args: ['--ignore-certificate-errors'] });
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 720 }, recordVideo: { dir: path.join(work, 'video'), size: { width: 1280, height: 720 } } });
  const page = await context.newPage();
  // The member opens the link once; the shell enrols and the application's login appears.
  await page.goto(origin + '/#' + code);
  await page.waitForURL(origin + '/login');
  await sleep(8000);
  await page.locator('input[name=user]').pressSequentially('alice', { delay: 90 * pace });
  await page.locator('input[name=password]').pressSequentially('correct horse', { delay: 60 * pace });
  await sleep(800);
  await page.click('#go');
  await page.waitForURL(origin + '/');
  await page.waitForFunction(() => document.getElementById('who').textContent === 'alice');
  await page.waitForFunction(() => /^([3-9]|\d\d)/.test(document.getElementById('ticks').textContent), null, { timeout: 20000 });
  check('the unchanged application works in the browser through the tunnel: cookie login, API call, server-sent events', true);
  await sleep(10000);

  const events = err.split('\n').filter((l) => l.includes('pq_e2e_established'));
  console.log('event: ' + (events[0] || '(none)'));
  check('the browser session is suite ct-e2e/1 (path web), hop key exchange X25519MLKEM768', events.some((l) => /suite=ct-e2e\/1/.test(l) && /path=web/.test(l) && /hop_key_exchange=X25519MLKEM768/.test(l)));

  // Revocation: the provider revokes the member; the running page loses the application.
  const members = JSON.parse(execFileSync(agent, ['expose', 'members', name, '--json'], { env: agentEnv }).toString());
  const member = members.find((m) => m.state === 'member');
  const ticksBefore = await page.textContent('#ticks');
  const t0 = Date.now();
  execFileSync(agent, ['expose', 'revoke', name, member.id], { env: agentEnv, stdio: 'pipe' });
  let stalled = null;
  await poll('the event stream stops after the revocation', async () => {
    const a = await page.textContent('#ticks').catch(() => null);
    await new Promise((r) => setTimeout(r, 1200));
    const b = await page.textContent('#ticks').catch(() => null);
    if (a === b) stalled = Date.now();
    return a === b;
  }, 15000).catch(() => {});
  check('after `expose revoke` the page gets no further event (' + (stalled ? ((stalled - t0) / 1000).toFixed(1) + ' s' : 'still running') + '; last before: ' + ticksBefore + ')', stalled !== null && stalled - t0 <= 10000);
  await sleep(7000);
  await page.reload().catch(() => {});
  await sleep(8000);
  const shellState = await page.getAttribute('html', 'data-ct-wrap').catch(() => null);
  const title = await page.title().catch(() => '');
  const who = await page.evaluate(() => fetch('/api/whoami').then((r) => r.status).catch(() => 0)).catch(() => 0);
  check('after a reload the revoked browser reaches the application no more (shell state ' + shellState + ', title "' + title + '", /api/whoami ' + who + ')', who !== 200 && title !== 'Home');
  await sleep(3000);
  await context.close();
  const files = readdirSync(path.join(work, 'video')).filter((f) => f.endsWith('.webm'));
  if (files.length === 1) renameSync(path.join(work, 'video', files[0]), video);
  check('one video was recorded', files.length === 1);
} catch (e) {
  check('the take ran to its end: ' + String(e.message || e).slice(0, 300), false);
} finally {
  if (browser) await browser.close().catch(() => {});
  expose.kill('SIGTERM');
  await sleep(300);
  try {
    execFileSync(agent, ['expose', 'remove', name, '--yes'], { env: agentEnv, stdio: 'pipe' });
  } catch {
    // the state directory goes with the work directory
  }
  stopAll();
}
process.exit(red);
