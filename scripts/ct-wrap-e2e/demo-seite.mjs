// The public ct-wrap demo page (docs/landing/ct-wrap) in a real browser, delivered over ct-wrap.
// Started by demo-seite.sh, which sets the environment.
//
// Real processes only: the control plane of this checkout serves the page for the demo host
// (crates/control-plane/src/wrap_demo.rs), `ct-agent expose --web` makes it a ct-wrap channel
// with that control plane as the unchanged web application, scripts/ct-wrap-demo/einladung.py
// hands out codes, and Chromium is the visitor. The browser resolves the demo host name to
// loopback (--host-resolver-rules); nothing else is changed in it.
//
// Standard output: one "ok ..." or "RED ..." line per check, then the panel as the page shows it.
import { spawn, execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';

const env = process.env;
const need = (k) => env[k] || (console.error('demo-seite.mjs: ' + k + ' is not set'), process.exit(64));
const [tests, agent, bundle, work, cpBin, site, shots] = ['DEMO_TESTS', 'DEMO_AGENT', 'DEMO_BUNDLE', 'DEMO_WORK', 'DEMO_CP', 'DEMO_SITE', 'DEMO_SHOTS'].map(need);
const [cpPort, webPort, invitePort] = ['DEMO_CP_PORT', 'DEMO_WEB_PORT', 'DEMO_INVITE_PORT'].map((k) => Number(need(k)));
const host = env.DEMO_HOST || 'wrap.ct-wrap-demo.test';
const repo = need('DEMO_REPO');
const { chromium } = createRequire(path.join(tests, 'package.json'))('playwright-core');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const poll = async (what, f, ms = 30000) => {
  const end = Date.now() + ms;
  for (;;) {
    const v = await f();
    if (v) return v;
    if (Date.now() > end) throw new Error('timeout: ' + what);
    await sleep(200);
  }
};
let red = 0;
const check = (text, good) => {
  console.log((good ? 'ok  ' : 'RED ') + text);
  if (!good) red = 1;
};

rmSync(work, { recursive: true, force: true });
mkdirSync(work, { recursive: true });
mkdirSync(shots, { recursive: true });
const state = path.join(work, 'state');
const agentEnv = { PATH: env.PATH, HOME: work, CT_AGENT_STATE_DIR: state };
const origin = 'https://' + host + ':' + webPort;
const name = 'web' + cpPort;
const children = [];
const logs = {};
const start = (label, cmd, args, opts) => {
  const c = spawn(cmd, args, Object.assign({ stdio: ['ignore', 'pipe', 'pipe'] }, opts));
  logs[label] = { out: '', err: '' };
  c.stdout.on('data', (d) => (logs[label].out += d));
  c.stderr.on('data', (d) => (logs[label].err += d));
  children.push(c);
  return c;
};
process.on('exit', () => children.forEach((c) => c.kill('SIGKILL')));
const dumpLogs = () => {
  for (const [k, v] of Object.entries(logs)) writeFileSync(path.join(work, k + '.log'), v.out + '\n--- stderr\n' + v.err);
};

// The control plane: the demo host gets the page, every other host is the control plane.
const [oidcKey, oidcPub] = [path.join(work, 'oidc.key'), path.join(work, 'oidc.pub.pem')];
execFileSync('openssl', ['genrsa', '-out', oidcKey, '2048'], { stdio: 'pipe' });
execFileSync('openssl', ['rsa', '-in', oidcKey, '-pubout', '-out', oidcPub], { stdio: 'pipe' });
start('cp', cpBin, [], {
  env: {
    PATH: env.PATH,
    CT_CONTROL_PLANE_LISTEN: '127.0.0.1:' + cpPort,
    CT_CONTROL_PLANE_DB: path.join(work, 'cp.db'),
    CT_ADMIN_SUPER_EMAIL: 'demo@ct-wrap.invalid',
    CT_OIDC_ISSUER: 'https://oidc.ct-wrap-demo.invalid/realms/demo',
    CT_OIDC_PUBKEY_PATH: oidcPub,
    CT_WRAP_DEMO_HOST: host,
    CT_WRAP_DEMO_DIR: site,
    CT_WRAP_DEMO_ORIGIN: origin,
    CT_WRAP_DEMO_INVITE_URL: 'http://127.0.0.1:' + invitePort + '/',
    CT_WRAP_DEMO_LIVE_REQUIRE_LOGIN: '0', // this run has no OIDC login; the anonymous path is under test
  },
});
const get = (port, p, hostHeader, headers = {}) =>
  new Promise((resolve) => {
    http
      .get({ host: '127.0.0.1', port, path: p, headers: Object.assign({ Host: hostHeader }, headers) }, (r) => {
        const chunks = [];
        r.on('data', (c) => chunks.push(c));
        r.on('end', () => resolve({ status: r.statusCode, headers: r.headers, body: Buffer.concat(chunks) }));
      })
      .on('error', () => resolve({ status: 0, headers: {}, body: Buffer.alloc(0) }));
  });
// The entrance of `expose --web`: TLS 1.3, X25519MLKEM768 only. Self-signed here (the testbed
// has no public name); on the real host it is the certificate of the demo host name.
const [cert, key] = [path.join(work, 'cert.pem'), path.join(work, 'key.pem')];
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=' + host,
  '-addext', 'subjectAltName=DNS:' + host, '-keyout', key, '-out', cert], { stdio: 'pipe' });
const tlsGroup = (curve) =>
  new Promise((resolve) => {
    const req = https.get({ host: '127.0.0.1', port: webPort, path: '/', servername: host, rejectUnauthorized: false, ecdhCurve: curve, minVersion: 'TLSv1.3' }, (r) => {
      r.resume();
      resolve('HTTP ' + r.statusCode);
    });
    req.on('error', (e) => resolve('refused (' + (e.code || e.message) + ')'));
    req.setTimeout(5000, () => req.destroy(new Error('timeout')));
  });

let browser;
try {
  await poll('the control plane', async () => (await get(cpPort, '/', 'localhost')).status !== 0, 30000);
  // Before ct-wrap is in front of it: the files and the byte ranges of the demo host.
  const direct = await get(cpPort, '/', host);
  check('the control plane serves the page for the demo host (HTTP ' + direct.status + ', ' + direct.body.length + ' bytes)', direct.status === 200 && /status\.js/.test(direct.body.toString()));
  const other = await get(cpPort, '/', 'localhost');
  check('any other host is the control plane unchanged (HTTP ' + other.status + ', not the demo page)', !/ctw-state/.test(other.body.toString()));
  const ranged = await get(cpPort, '/ct-wrap-demo-v2.mp4', host, { Range: 'bytes=1000-1999' });
  check('the video answers a byte range (HTTP ' + ranged.status + ', ' + ranged.headers['content-range'] + ', ' + ranged.body.length + ' bytes)', ranged.status === 206 && ranged.body.length === 1000);
  const hidden = await get(cpPort, '/portal/login', host);
  check('no other route of the control plane exists under the demo host (/portal/login: HTTP ' + hidden.status + ')', hidden.status === 404);

  // The provider: `expose --web` with the control plane as the web application.
  start('expose', agent, ['expose', '--web', '127.0.0.1:' + cpPort, '--web-listen', '127.0.0.1:' + webPort, '--web-bundle', bundle,
    '--web-tls-cert', cert, '--web-tls-key', key, '--web-origin', origin], { env: agentEnv });
  await poll('the first invite code of expose --web', () => /^ctw1-\S+$/m.test(logs.expose.out), 30000);
  console.log('ct-agent: ' + execFileSync(agent, ['--version']).toString().trim());
  start('einladung', 'python3', [path.join(repo, 'scripts/ct-wrap-demo/einladung.py'), '--agent', agent, '--name', name,
    '--listen', '127.0.0.1:' + invitePort, '--per-minute', '10'], { env: agentEnv });
  await poll('the invitation source', async () => /invitations for/.test(logs.einladung.err), 15000);

  check('the entrance with X25519MLKEM768: ' + (await tlsGroup('X25519MLKEM768')), /^HTTP /.test(await tlsGroup('X25519MLKEM768')));
  const classic = await tlsGroup('X25519:P-256');
  check('the entrance refuses a browser without the hybrid group (X25519 and P-256 only: ' + classic + ')', /^refused/.test(classic));

  browser = await chromium.launch({ args: ['--host-resolver-rules=MAP ' + host + ' 127.0.0.1', '--ignore-certificate-errors', '--autoplay-policy=no-user-gesture-required'] });

  // A visitor follows the link on the landing page: /ct-wrap/live -> https://<demo host>/#<code>.
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  await page.goto('http://127.0.0.1:' + cpPort + '/ct-wrap/live');
  await page.waitForFunction(() => document.documentElement.dataset.ctwState === 'hybrid', null, { timeout: 60000 });
  check('the link on the landing page leads to the page through the channel (' + page.url() + ', no code left in the address)', page.url() === origin + '/');
  const controlled = await page.evaluate(() => !!navigator.serviceWorker.controller);
  check('the ct-wrap service worker controls the page', controlled);

  // The video comes through the tunnel too.
  await page.evaluate(() => {
    const v = document.getElementById('demo-video');
    v.muted = true;
    return v.play();
  });
  await poll('the video plays', () => page.evaluate(() => document.getElementById('demo-video').currentTime > 4), 60000);
  const media = await page.evaluate(() => {
    const v = document.getElementById('demo-video');
    return { t: v.currentTime, d: v.duration, w: v.videoWidth, h: v.videoHeight };
  });
  check('the video plays through the tunnel (' + media.t.toFixed(1) + ' s of ' + media.d.toFixed(1) + ' s, ' + media.w + 'x' + media.h + ')', media.t > 4 && media.w === 1920);
  await poll('two round trips', () => page.evaluate(() => /\(([2-9]|\d\d+) gemessen\)/.test(document.getElementById('ctw-echo').textContent)), 20000);
  const panel = await page.evaluate(() => {
    const o = {};
    for (const el of document.querySelectorAll('#ctw dd')) o[el.id] = el.textContent;
    o.state = document.getElementById('ctw-state').textContent;
    o.data = document.documentElement.dataset.ctwState;
    return o;
  });
  check('the panel is green: ' + panel.state, panel.data === 'hybrid' && panel.state === 'Hybrid gesichert über ct-wrap');
  check('suite ' + panel['ctw-suite'] + ', key exchange ' + panel['ctw-kem'], panel['ctw-suite'] === 'ct-e2e/1' && panel['ctw-kem'] === 'X25519MLKEM768');
  const members = JSON.parse(execFileSync(agent, ['expose', 'members', name, '--json'], { env: agentEnv }).toString());
  check('the anchor shown is the channel fingerprint (' + panel['ctw-anchor'] + '; members of the channel: ' + members.length + ')', panel['ctw-anchor'].length >= 8);
  const events = logs.expose.err.split('\n').filter((l) => l.includes('pq_e2e_established'));
  console.log('event: ' + (events[events.length - 1] || '(none)'));
  check('the provider logged the browser session as suite ct-e2e/1, path web, hop key exchange X25519MLKEM768', events.some((l) => /suite=ct-e2e\/1/.test(l) && /path=web/.test(l) && /hop_key_exchange=X25519MLKEM768/.test(l)));
  const session = panel['ctw-session'].replace('…', '');
  check('the session in the panel is the provider\'s session (handshake hash ' + session + ' in its log)', events.some((l) => l.includes(session)));
  check('bytes through the tunnel are counted (' + panel['ctw-bytes'] + ')', /MiB|KiB/.test(panel['ctw-bytes']));
  for (const [k, v] of Object.entries(panel)) console.log('panel ' + k + ': ' + v);
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: path.join(shots, 'demo-seite-hybrid.png') });
  await page.locator('#demo-video').scrollIntoViewIfNeeded();
  await sleep(500);
  await page.screenshot({ path: path.join(shots, 'demo-seite-hybrid-video.png') });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.evaluate(() => window.scrollTo(0, 0));
  await sleep(500);
  await page.screenshot({ path: path.join(shots, 'demo-seite-hybrid-mobil.png') });

  // The same page, not through ct-wrap: straight from the control plane. Red, and says why.
  const plain = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const p2 = await plain.newPage();
  await p2.goto('http://' + host + ':' + cpPort + '/');
  await p2.waitForFunction(() => document.documentElement.dataset.ctwState === 'red', null, { timeout: 20000 });
  const redText = await p2.textContent('#ctw-state');
  const why = await p2.textContent('#ctw-why');
  const redFacts = await p2.evaluate(() => [...document.querySelectorAll('#ctw dd')].map((d) => d.textContent).filter((t) => t !== '–'));
  check('loaded without ct-wrap the panel is red: ' + redText + ' -- ' + why.slice(0, 80) + '…', redText === 'NICHT hybrid gesichert');
  check('and shows no channel value (' + (redFacts.length ? redFacts.join(', ') : 'all empty') + ')', redFacts.length === 0);
  await p2.screenshot({ path: path.join(shots, 'demo-seite-rot.png') });

  // Without an invitation the entrance shows the shell, not the page.
  const stranger = await browser.newContext({ ignoreHTTPSErrors: true });
  const p3 = await stranger.newPage();
  await p3.goto(origin + '/');
  await p3.waitForFunction(() => document.documentElement.dataset.ctWrap === 'invite', null, { timeout: 30000 });
  const strangerTitle = await p3.title();
  const leaked = await p3.evaluate(() => fetch('/index.html').then((r) => r.status).catch(() => 0));
  check('a browser without an invitation gets the shell and not the page (title "' + strangerTitle + '", /index.html: ' + leaked + ')', strangerTitle !== '' && !/ct-wrap —/.test(strangerTitle) && leaked !== 200);

  // Revocation ends it: the panel of the open page turns red.
  const member = members.find((m) => m.state === 'member');
  execFileSync(agent, ['expose', 'revoke', name, member.id], { env: agentEnv, stdio: 'pipe' });
  const t0 = Date.now();
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForFunction(() => document.documentElement.dataset.ctwState === 'red', null, { timeout: 20000 }).catch(() => {});
  const after = await page.evaluate(() => document.documentElement.dataset.ctwState);
  check('after `expose revoke` the open page shows red within ' + ((Date.now() - t0) / 1000).toFixed(1) + ' s (' + (await page.textContent('#ctw-why')).slice(0, 90) + ')', after === 'red');
  await page.screenshot({ path: path.join(shots, 'demo-seite-widerrufen.png') });
} catch (e) {
  check('the run reached its end: ' + String(e.stack || e).slice(0, 400), false);
} finally {
  if (browser) await browser.close().catch(() => {});
  dumpLogs();
  for (const c of children) c.kill('SIGTERM');
  await sleep(300);
  try {
    execFileSync(agent, ['expose', 'remove', name, '--yes'], { env: agentEnv, stdio: 'pipe' });
  } catch {
    // the state directory goes with the work directory
  }
}
process.exit(red);
