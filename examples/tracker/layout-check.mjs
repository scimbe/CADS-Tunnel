// Layout-Sperre fuer die Tracker-Demo (Vorfall 2026-12-05: Dossier-Luecken, gequetschte
// Werte, Miner-Kacheln ragten aus ihrer Kachel). Laedt die Seite, fuehrt Vollscan samt
// Malware-Simulation und Miner aus und prueft je Breite, dass kein sichtbares Element
// rechts aus seinem Elternelement ragt und die Seite nicht horizontal scrollt.
// Aufruf: node layout-check.mjs [URL]   (Exit 1 = Layout kaputt). Vor jedem Tracker-Deploy.
import { chromium, webkit, firefox } from 'playwright';

const URL = process.argv[2] || 'https://tracker.bunsenbrenner.org/';
const BREITEN = [375, 768, 1024, 1440];
// Absichtlich ausserhalb: Autofill-Falle (#mwtrapf, position:fixed neben dem Bildschirm), Adblock-Koeder.
const AUSNAHMEN = ['#mwtrapf', '.ad-banner', '.adsbox', '#ad-slot'];

// WebKit = Safari-Engine des CTO; Chromium und Firefox (Gecko) zusaetzlich. Screenshots je Lauf nach ./layout-shots/.
let rot = 0;
for (const [bname, bt] of [['chromium', chromium], ['webkit', webkit], ['firefox', firefox]]) {
for (const w of BREITEN) {
  // Frischer Browser je Breite: headless WebKit (Linux) stuerzte nach mehreren Laeufen samt Miner-Workern ab.
  const browser = await bt.launch();
  const page = await browser.newPage({ viewport: { width: w, height: 900 } });
  await page.goto(URL, { waitUntil: 'networkidle' });
  await page.getByText('Alles erlauben', { exact: true }).click();
  await page.getByRole('button', { name: /Zeig mir, was du/ }).click();
  await page.waitForTimeout(15000);
  const sim = page.getByRole('button', { name: /Simulation starten/ });
  if (await sim.count()) { await sim.first().click(); await page.waitForTimeout(1500); }
  const trap = page.locator('#mwcjtrap');
  if (await trap.count()) { await trap.click({ force: true }).catch(() => {}); }
  const miner = page.getByRole('button', { name: /Miner (erneut )?starten/ });
  if (await miner.count()) { await miner.first().click(); await page.waitForTimeout(3000); }
  const befund = await page.evaluate((aus) => {
    const skip = (e) => aus.some((s) => e.matches(s) || e.closest(s));
    const out = [];
    for (const e of document.querySelectorAll('main *')) {
      const p = e.parentElement;
      if (!p || skip(e) || e.closest('#heatmap')) continue;
      const cs = getComputedStyle(e);
      if (cs.position === 'absolute' || cs.position === 'fixed' || cs.display === 'none') continue;
      if (/auto|scroll|hidden|clip/.test(getComputedStyle(p).overflowX)) continue;
      const r = e.getBoundingClientRect(), q = p.getBoundingClientRect();
      if (r.width > 0 && q.width > 0 && r.right > q.right + 2)
        out.push(`${e.tagName}.${e.className}#${e.id} ragt ${Math.round(r.right - q.right)}px aus ${p.tagName}.${p.className}`);
    }
    // Vorfall 2026-12-05 (Safari): leere weisse Flaeche in der Clickjacking-Kachel. Keine sichtbaren
    // iframes/Canvas-Flaechen ohne Inhalt in der Malware-Sektion.
    for (const e of document.querySelectorAll('#malware-sec iframe, #malware-sec canvas, main > iframe, body > iframe')) {
      const r = e.getBoundingClientRect();
      if (r.width > 4 && r.height > 4 && r.right > 0 && r.bottom > 0 && getComputedStyle(e).visibility !== 'hidden')
        out.push(`${e.tagName}#${e.id} sichtbar ${Math.round(r.width)}x${Math.round(r.height)} (leere Flaeche)`);
    }
    const hscroll = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
    return { out: out.slice(0, 20), hscroll };
  }, AUSNAHMEN);
  const ok = !befund.hscroll && befund.out.length === 0;
  await page.locator('#malware-sec').screenshot({ path: `layout-shots/${bname}-${w}.png` }).catch(() => {});
  console.log(`${ok ? 'OK    ' : 'FEHLER'} ${bname} ${w}px${befund.hscroll ? ' horizontaler Bildlauf' : ''}`);
  for (const z of befund.out) console.log('   ' + z);
  if (!ok) rot = 1;
  await page.close();
  await browser.close();
}
}
process.exit(rot);
