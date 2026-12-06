// ct-wrap demo page: shows, in the page itself, the channel this page was delivered over.
//
// The page is an ordinary web application behind `ct-agent expose --web`. A browser that is a
// member of the demo channel runs the ct-wrap service worker; the worker fetches every file of
// this origin through a ct-e2e/1 session and never from the network. This script asks that
// worker for the state of its session (message `ct-wrap-status`, the same one the shell's own
// status page uses) and measures what it can measure itself:
//
//   - channel fingerprint (the anchor: the channel id from the invitation, stored with the member)
//   - session: the handshake hash of the current ct-e2e/1 session
//   - key changes: how often the handshake hash changed while this page was open (every new
//     session is a new hybrid handshake; the worker starts one when the key lifetime is used up)
//   - bytes through the tunnel: Resource Timing of this page's own requests
//   - round trip: a small request through the tunnel every few seconds
//
// Suite and key exchange are not measured here: the browser client has exactly one suite,
// ct-e2e/1, and no classical fallback. If the page did not come through the worker, or the
// worker has no session, the panel is red and says why. Nothing here downgrades.
(function () {
  'use strict';

  const POLL_MS = 1500;
  const ECHO_MS = 5000;
  const $ = (id) => document.getElementById(id);
  const hashes = new Set();
  let lastHash = null;
  let echoMs = null;
  let echoCount = 0;

  function set(id, text) {
    const el = $(id);
    if (el && el.textContent !== text) el.textContent = text;
  }

  function fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1).replace('.', ',') + ' KiB';
    return (n / 1024 / 1024).toFixed(2).replace('.', ',') + ' MiB';
  }

  function state(ok, headline, why) {
    document.documentElement.dataset.ctwState = ok ? 'hybrid' : 'red';
    set('ctw-state', headline);
    set('ctw-why', why || '');
    $('ctw-why').hidden = !why;
  }

  function clearFacts() {
    for (const id of ['ctw-suite', 'ctw-kem', 'ctw-anchor', 'ctw-session', 'ctw-rekeys', 'ctw-bytes', 'ctw-echo', 'ctw-streams', 'ctw-grant']) set(id, '–');
  }

  // Bytes of this origin's own requests (not the shell below /.ct-wrap/), as the browser
  // reports them in Resource Timing. Every such request was answered by the worker, i.e.
  // came through the tunnel.
  function tunnelBytes() {
    let sum = 0;
    let n = 0;
    const entries = performance.getEntriesByType('navigation').concat(performance.getEntriesByType('resource'));
    for (const e of entries) {
      let url;
      try {
        url = new URL(e.name, location.href);
      } catch (_) {
        continue;
      }
      if (url.origin !== location.origin || url.pathname.startsWith('/.ct-wrap/')) continue;
      sum += e.encodedBodySize || e.decodedBodySize || 0;
      n++;
    }
    return { sum, n };
  }

  function showBytes() {
    // Only while the page is carried by the tunnel; otherwise nothing went through it.
    if (document.documentElement.dataset.ctwState !== 'hybrid') return;
    const b = tunnelBytes();
    set('ctw-bytes', fmtBytes(b.sum) + ' in ' + b.n + ' Anfragen');
  }

  function ask(message) {
    return new Promise((resolve, reject) => {
      const worker = navigator.serviceWorker && navigator.serviceWorker.controller;
      if (!worker) {
        reject(new Error('no_worker'));
        return;
      }
      const channel = new MessageChannel();
      const timer = setTimeout(() => reject(new Error('timeout')), 20000);
      channel.port1.onmessage = (event) => {
        clearTimeout(timer);
        resolve(event.data);
      };
      worker.postMessage(message, [channel.port2]);
    });
  }

  async function poll() {
    if (!('serviceWorker' in navigator) || !navigator.serviceWorker.controller) {
      clearFacts();
      state(false, 'NICHT hybrid gesichert',
        'Diese Seite kam nicht über ct-wrap zu Ihnen, sondern direkt über eine gewöhnliche HTTPS-Verbindung. ' +
        'Es läuft kein ct-wrap-Kanal; geschützt hat nur das klassische TLS der Webseite.');
      return;
    }
    let s;
    try {
      s = await ask({ type: 'ct-wrap-status', connect: true });
    } catch (e) {
      clearFacts();
      state(false, 'NICHT hybrid gesichert', 'Der ct-wrap-Dienst im Browser antwortet nicht (' + e.message + ').');
      return;
    }
    set('ctw-build', s.build ? s.build.slice(0, 16) + '…' : '–');
    if (s.killed || !s.enrolled || !s.connected || !s.handshakeHash) {
      clearFacts();
      const why = s.killed
        ? 'Der Anbieter hat den Browserzugang abgeschaltet.'
        : !s.enrolled
          ? 'Dieser Browser ist nicht Mitglied des Kanals.'
          : 'Der Kanal ist gerade nicht aufgebaut' + (s.error ? ' (' + s.error.code + ': ' + s.error.message + ')' : '') + '.';
      state(false, 'NICHT hybrid gesichert', why + ' Die Seite lädt nichts auf anderem Weg nach.');
      return;
    }
    if (s.handshakeHash !== lastHash) {
      hashes.add(s.handshakeHash);
      lastHash = s.handshakeHash;
    }
    state(true, 'Hybrid gesichert über ct-wrap');
    set('ctw-suite', 'ct-e2e/1');
    set('ctw-kem', 'X25519MLKEM768');
    set('ctw-anchor', s.fingerprint || '–');
    set('ctw-session', s.handshakeHash.slice(0, 16) + '…');
    set('ctw-rekeys', String(hashes.size - 1) + (hashes.size > 1 ? ' (' + hashes.size + ' Sitzungen)' : ''));
    set('ctw-streams', String(s.streams));
    set('ctw-grant', s.grantExpiresAt ? new Date(s.grantExpiresAt * 1000).toLocaleString('de-DE') : '–');
    if (echoMs !== null) set('ctw-echo', echoMs + ' ms (' + echoCount + ' gemessen)');
    showBytes();
  }

  // A small request through the tunnel: the round trip of data in both directions.
  async function echo() {
    if (!navigator.serviceWorker || !navigator.serviceWorker.controller) return;
    const t0 = performance.now();
    try {
      const r = await fetch('echo.txt?n=' + echoCount, { cache: 'no-store' });
      await r.arrayBuffer();
      if (r.ok) {
        echoMs = Math.round(performance.now() - t0);
        echoCount++;
      }
    } catch (_) {
      // the next status poll reports the state
    }
  }

  async function loop() {
    try {
      await poll();
    } finally {
      setTimeout(loop, POLL_MS);
    }
  }

  // The video is played from the tunnel like every other file, in byte ranges; each range is
  // an entry of Resource Timing.
  if ('PerformanceObserver' in window) {
    try {
      new PerformanceObserver(() => showBytes()).observe({ type: 'resource', buffered: true });
    } catch (_) {
      // older browsers: the poll updates the count
    }
  }

  clearFacts();
  set('ctw-echo', '–');
  loop();
  echo();
  setInterval(echo, ECHO_MS);
})();
