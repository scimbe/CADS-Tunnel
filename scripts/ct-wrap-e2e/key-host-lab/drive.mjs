// The browser half of key-host-lab.sh: Chromium (Playwright) with a profile that survives between
// calls, so what is stored in the key origin's database is still there after an edge restart.
//
//   node drive.mjs enrol <invite code>   open the application with the code; expect its login page
//   node drive.mjs load                  open the application again; expect its login page
//   node drive.mjs refused               open it; expect NOT to get the application
//
// Prints one JSON line: {ok, title, url, frames, status}. `frames` are the frame URLs, which show
// that the key origin was loaded from its own host through the edge.
import { createRequire } from 'node:module';
const { chromium } = createRequire('/opt/pw/node_modules/')('playwright-core');

const [cmd, arg] = process.argv.slice(2);
const origin = process.env.LAB_ORIGIN;
const profile = process.env.LAB_PROFILE;
const context = await chromium.launchPersistentContext(profile, {
  ignoreHTTPSErrors: true,
  args: ['--ignore-certificate-errors', '--disable-features=Translate,LocalNetworkAccessChecks,BlockInsecurePrivateNetworkRequests', '--enable-features=ThirdPartyStoragePartitioning'],
});
const page = context.pages()[0] || (await context.newPage());
const out = { ok: false };
const log = [];
page.on('console', (m) => ['error', 'warning'].includes(m.type()) && log.push(m.text().slice(0, 160)));
try {
  const want = cmd !== 'refused';
  const target = cmd === 'enrol' ? origin + '/#' + arg : origin + '/login';
  // An address that does not answer at all (a name the edge does not serve) is a refusal, not an error of the lab.
  const reached = await page.goto(target, { waitUntil: 'commit' }).then(() => true, (e) => { out.error = String(e.message).split('\n')[0]; return false; });
  if (!reached) { out.ok = !want; out.title = ''; console.log(JSON.stringify(out)); await context.close(); process.exit(0); }
  try {
    await page.waitForFunction(() => document.title === 'Login', null, { timeout: want ? 40000 : 12000 });
    out.ok = want;
  } catch {
    out.ok = !want;
  }
  out.title = await page.title().catch(() => '');
  out.url = page.url();
  out.frames = page.frames().map((f) => f.url()).filter((u) => u && u !== 'about:blank');
  out.text = await page.evaluate(() => document.body.innerText.slice(0, 160)).catch(() => '');
  out.console = log.slice(-4);
  out.status = await page.evaluate(async () => (await CtWrapRelay.call('status', { connect: false })).status).catch((e) => String(e).slice(0, 80));
} finally {
  console.log(JSON.stringify(out));
  await context.close();
}
