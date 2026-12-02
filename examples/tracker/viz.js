/* viz.js — grafische Aufbereitung & Verhaltens-Sonden für die Datenspur-Demo.
   Reine Canvas/SVG-Zeichnung ohne Drittbibliotheken, nativ im Dunkel-Theme,
   mobile-first (Touch/Pointer, ResizeObserver, DPR-Skalierung).
   Wird von index.html VOR dem Haupt-Skript geladen. */
'use strict';
(function () {
  var $ = function (s) { return document.querySelector(s); };
  var C = {
    accent: '#58a6ff', warn: '#f85149', amber: '#e3b341', green: '#36e07b',
    fg: '#e6edf3', muted: '#8b949e', faint: '#6e7681',
    grid: '#21262d', surface: '#161b22', panel2: '#0d1117', line: '#30363d'
  };
  var REDUCE = false;
  try { REDUCE = matchMedia('(prefers-reduced-motion:reduce)').matches; } catch (e) {}

  function ease(t) { return 1 - Math.pow(1 - t, 3); }
  function fmtDE(n) { try { return n.toLocaleString('de-DE'); } catch (e) { return String(n); } }

  /* ---------- Canvas-Basis: DPR-Skalierung + ResizeObserver ---------- */
  function fit(cv) {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var w = cv.clientWidth || (cv.parentElement && cv.parentElement.clientWidth) || 300;
    /* Logische Höhe EINFRIEREN: cv.height=… schreibt ins height-Attribut zurück —
       ein erneutes Auslesen würde die Höhe bei jedem fit() um den DPR-Faktor
       vervielfachen (Resize-Feedback-Schleife). */
    if (!cv.dataset.h) cv.dataset.h = String(parseInt(cv.getAttribute('height') || '160', 10) || 160);
    var h = parseInt(cv.dataset.h, 10);
    cv.style.width = '100%';
    cv.style.height = h + 'px';
    cv.width = Math.max(1, Math.round(w * dpr));
    cv.height = Math.max(1, Math.round(h * dpr));
    var ctx = cv.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx: ctx, w: w, h: h };
  }
  /* Zeichnet neu, sobald das Element (z. B. nach dem Einblenden/Resize) Platz hat. */
  function responsive(cv, draw) {
    if (!cv) return;
    if ('ResizeObserver' in window) {
      try {
        new ResizeObserver(function () {
          var w = cv.clientWidth || 0;
          if (w > 40) draw(true); /* true = ohne Animation neu zeichnen */
        }).observe(cv);
      } catch (e) {}
    }
  }

  /* ---------- Entropie-Balkendiagramm (eine Serie, Betrag) ----------
     rows: [{label, bits}] — sortiert, horizontale Balken, 4px runde Daten-Enden,
     quadratische Basis, Haarline-Gitter, Werte an der Spitze (Text-Token). */
  var entState = {};  function entropyChart(cv, rows) {
    if (!cv) return;
    var sorted = rows.filter(function (r) { return r.bits > 0; })
      .sort(function (a, b) { return b.bits - a.bits; });
    cv.dataset.h = String(Math.max(150, sorted.length * 30 + 46));
    cv.style.height = cv.dataset.h + 'px';
    var maxBits = Math.max.apply(null, sorted.map(function (r) { return r.bits; }).concat([1]));
    var start = null, dur = REDUCE ? 1 : 750;
    function draw(immediate) {
      var s = fit(cv);
      if (immediate) start = null;
      if (start === null) start = performance.now();
      var t = Math.min(1, (performance.now() - start) / dur);
      var f = ease(t);
      var ctx = s.ctx;
      ctx.clearRect(0, 0, s.w, s.h);
      var narrow = s.w < 440;
      var labelW = narrow ? 0 : Math.min(150, Math.max(110, s.w * 0.32));
      var padL = 8, padR = 44, padT = 24;
      var plotW = s.w - labelW - padL - padR;
      var y = padT;
      /* Haarline-Gitter: 0/25/50/75/100 % von maxBits */
      ctx.strokeStyle = C.grid; ctx.lineWidth = 1;
      ctx.font = '10px ' + 'ui-monospace,Menlo,monospace';
      ctx.fillStyle = C.faint; ctx.textBaseline = 'top';
      for (var g = 0; g <= 4; g++) {
        var gx = padL + labelW + plotW * g / 4;
        if (gx > padL + labelW) {
          ctx.beginPath(); ctx.moveTo(gx + 0.5, 6); ctx.lineTo(gx + 0.5, s.h - 4); ctx.stroke();
        }
        ctx.textAlign = 'center';
        ctx.fillText(String(Math.round(maxBits * g / 4)), gx, 2);
      }
      sorted.forEach(function (r) {
        var bh = narrow ? 12 : 14;
        var valW = plotW * (r.bits / maxBits) * f;
        var bx = padL + labelW, by = y + (narrow ? 18 : 4);
        if (narrow) {
          ctx.textAlign = 'left'; ctx.fillStyle = C.muted;
          ctx.font = '11px system-ui,-apple-system,sans-serif';
          ctx.fillText(r.label, bx - labelW, y);
          y += 18;
        } else {
          ctx.textAlign = 'right'; ctx.fillStyle = C.muted;
          ctx.font = '11.5px system-ui,-apple-system,sans-serif';
          ctx.fillText(r.label, bx - 8, y + 4);
        }
        /* Balken: quadratische Basis links, 4px rund rechts */
        if (valW > 0.5) {
          ctx.fillStyle = C.accent;
          var rr = Math.min(4, bh / 2, valW);
          ctx.beginPath();
          ctx.moveTo(bx, by);
          ctx.lineTo(bx + valW - rr, by);
          ctx.quadraticCurveTo(bx + valW, by, bx + valW, by + rr);
          ctx.lineTo(bx + valW, by + bh - rr);
          ctx.quadraticCurveTo(bx + valW, by + bh, bx + valW - rr, by + bh);
          ctx.lineTo(bx, by + bh);
          ctx.closePath(); ctx.fill();
        }
        /* Wert an der Spitze (Text-Token, nie Datenfarbe) */
        ctx.textAlign = 'left'; ctx.fillStyle = C.fg;
        ctx.font = '10.5px ui-monospace,Menlo,monospace';
        ctx.fillText(r.bits + ' bit', bx + Math.max(valW, 2) + 6, by + 1);
        y += narrow ? 20 : 24;
      });
      if (t < 1) requestAnimationFrame(function () { draw(false); });
    }
    start = null;
    draw(false);
    responsive(cv, function () { start = null; draw(false); });
  }

  /* ---------- Sparkline (eine Serie, Zeitverlauf) ----------
     data: Zahlen; opts: {max, color, unit} */
  function sparkline(cv, data, opts) {
    if (!cv) return;
    opts = opts || {};
    var s = fit(cv);
    var ctx = s.ctx;
    ctx.clearRect(0, 0, s.w, s.h);
    var col = opts.color || C.accent;
    /* Basis-Hairline */
    ctx.strokeStyle = C.grid; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(0, s.h - 10.5); ctx.lineTo(s.w, s.h - 10.5); ctx.stroke();
    if (!data || data.length < 2) {
      ctx.fillStyle = C.faint; ctx.font = '11px system-ui,sans-serif';
      ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
      ctx.fillText(opts.hint || 'wartet auf Daten…', s.w / 2, s.h / 2);
      return;
    }
    var d = data.slice(-140);
    var max = opts.max || Math.max.apply(null, d) || 1;
    var min = opts.min != null ? opts.min : Math.min.apply(null, d);
    var span = (max - min) || 1;
    var pad = 12, top = 8, bot = s.h - 10;
    var X = function (i) { return pad + (s.w - 2 * pad - 46) * i / (d.length - 1); };
    var Y = function (v) { return bot - (bot - top) * ((v - min) / span); };
    /* Flächen-Wash ~10 % */
    ctx.beginPath();
    ctx.moveTo(X(0), Y(d[0]));
    d.forEach(function (v, i) { ctx.lineTo(X(i), Y(v)); });
    ctx.lineTo(X(d.length - 1), bot); ctx.lineTo(X(0), bot); ctx.closePath();
    ctx.globalAlpha = 0.1; ctx.fillStyle = col; ctx.fill(); ctx.globalAlpha = 1;
    /* 2px-Linie, runde Kappen */
    ctx.strokeStyle = col; ctx.lineWidth = 2;
    ctx.lineJoin = 'round'; ctx.lineCap = 'round';
    ctx.beginPath();
    d.forEach(function (v, i) { i ? ctx.lineTo(X(i), Y(v)) : ctx.moveTo(X(0), Y(v)); });
    ctx.stroke();
    /* End-Punkt >=8px mit 2px Surface-Ring */
    var lx = X(d.length - 1), ly = Y(d[d.length - 1]);
    ctx.beginPath(); ctx.arc(lx, ly, 5, 0, 7); ctx.fillStyle = col; ctx.fill();
    ctx.lineWidth = 2; ctx.strokeStyle = C.surface; ctx.stroke();
    /* Selektives Direkt-Label: nur der letzte Wert */
    ctx.fillStyle = C.fg; ctx.font = '11px ui-monospace,Menlo,monospace';
    ctx.textAlign = 'left'; ctx.textBaseline = 'middle';
    var last = d[d.length - 1];
    var txt = (opts.fmt ? opts.fmt(last) : Math.round(last * 10) / 10) + (opts.unit || '');
    ctx.fillText(txt, lx + 9, ly);
  }

  /* ---------- Ring-Meter (Verhältnis gegen 100 %, Schweregrad-Farbe) ---------- */
  function ring(el, frac, severity) {
    if (!el) return;
    frac = Math.max(0, Math.min(1, frac || 0));
    var col = severity === 'warn' ? C.warn : severity === 'amber' ? C.amber : C.accent;
    var track = severity === 'warn' ? 'rgba(248,81,73,.16)' : severity === 'amber' ? 'rgba(227,179,65,.16)' : 'rgba(88,166,255,.16)';
    el.innerHTML =
      '<svg width="64" height="64" viewBox="0 0 64 64" role="img">' +
      '<circle cx="32" cy="32" r="26" fill="none" stroke="' + track + '" stroke-width="8"/>' +
      '<circle cx="32" cy="32" r="26" fill="none" stroke="' + col + '" stroke-width="8" stroke-linecap="round" ' +
      'stroke-dasharray="' + (frac * 163.4).toFixed(1) + ' 163.4" transform="rotate(-90 32 32)"/>' +
      '</svg><span class="ringval" style="color:' + col + '">' + Math.round(frac * 100) + '%</span>';
  }

  /* ---------- Zahl-Hochzähler (Hero-Zahl) ---------- */
  function countUp(el, target, suffix, dur) {
    if (!el) return;
    dur = dur || (REDUCE ? 1 : 900);
    var start = performance.now();
    function tick(now) {
      var f = ease(Math.min(1, (now - start) / dur));
      el.textContent = fmtDE(Math.round(target * f)) + (suffix || '');
      if (f < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  /* ================= Verhaltens-Sonden (Heatmap, Spur, Takt, Fokus) ================= */
  var B = {
    on: false, raf: 0, listeners: [], timers: [],
    heatCv: null, heatOn: false,
    trail: [], pts: 0,
    dwell: [], flights: [], down: {},
    scrollSeries: [],
    visibleSecs: 0, totalSecs: 0,
    tilt: { alpha: null, beta: null, gamma: null, got: false },
    last: null
  };

  function stamp(x, y, big) {
    if (!B.heatCv) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var ctx = B.heatCv.getContext('2d');
    var r = (big ? 44 : 26) * dpr;
    var g = ctx.createRadialGradient(x * dpr, y * dpr, 0, x * dpr, y * dpr, r);
    g.addColorStop(0, big ? 'rgba(255,120,60,.28)' : 'rgba(88,166,255,.16)');
    g.addColorStop(1, 'rgba(88,166,255,0)');
    ctx.globalCompositeOperation = 'lighter';
    ctx.fillStyle = g;
    ctx.beginPath(); ctx.arc(x * dpr, y * dpr, r, 0, 7); ctx.fill();
  }

  function heatFrame() {
    if (!B.on) return;
    if (B.heatOn && B.heatCv) {
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      var ctx = B.heatCv.getContext('2d');
      ctx.globalCompositeOperation = 'destination-out';
      ctx.fillStyle = 'rgba(0,0,0,.012)';
      ctx.fillRect(0, 0, B.heatCv.width, B.heatCv.height);
      ctx.globalCompositeOperation = 'source-over';
    }
    B.raf = requestAnimationFrame(heatFrame);
  }

  function sizeHeat() {
    if (!B.heatCv) return;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    B.heatCv.width = Math.round(innerWidth * dpr);
    B.heatCv.height = Math.round(innerHeight * dpr);
  }

  function drawTrail() {
    var cv = $('#pathcv');
    if (!cv) return;
    var s = fit(cv), ctx = s.ctx;
    ctx.clearRect(0, 0, s.w, s.h);
    ctx.strokeStyle = C.grid; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(0, s.h - 10.5); ctx.lineTo(s.w, s.h - 10.5); ctx.stroke();
    var now = performance.now();
    B.trail = B.trail.filter(function (p) { return now - p.t < 9000; });
    if (B.trail.length < 2) {
      ctx.fillStyle = C.faint; ctx.font = '11px system-ui,sans-serif';
      ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
      ctx.fillText('bewege den Zeiger / Finger über die Seite…', s.w / 2, s.h / 2);
      return;
    }
    var pad = 10;
    var X = function (p) { return pad + (s.w - 2 * pad) * p.x; };
    var Y = function (p) { return pad + (s.h - 2 * pad) * p.y; };
    for (var i = 1; i < B.trail.length; i++) {
      var a = B.trail[i - 1], b = B.trail[i];
      var age = (now - b.t) / 9000;
      ctx.strokeStyle = C.accent; ctx.globalAlpha = Math.max(0.08, 0.9 * (1 - age));
      ctx.lineWidth = 2; ctx.lineCap = 'round';
      ctx.beginPath(); ctx.moveTo(X(a), Y(a)); ctx.lineTo(X(b), Y(b)); ctx.stroke();
    }
    ctx.globalAlpha = 1;
    var last = B.trail[B.trail.length - 1];
    ctx.beginPath(); ctx.arc(X(last), Y(last), 5, 0, 7);
    ctx.fillStyle = C.accent; ctx.fill();
    ctx.lineWidth = 2; ctx.strokeStyle = C.surface; ctx.stroke();
  }

  var kdLast = null;
  function onKD(e) {
    if (e.isTrusted === false) return;
    var t = e.target;
    var isField = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA');
    var printable = e.key && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey;
    if (!isField || !printable) return;
    if (e.type === 'keydown' && B.down[e.code] == null) {
      B.down[e.code] = e.timeStamp;
      if (kdLast != null) B.flights.push(e.timeStamp - kdLast);
      kdLast = e.timeStamp;
    } else if (e.type === 'keyup' && B.down[e.code] != null) {
      var dw = e.timeStamp - B.down[e.code];
      delete B.down[e.code];
      if (dw > 0 && dw < 2000) {
        B.dwell.push(dw);
        if (B.dwell.length > 140) B.dwell.shift();
        var kd = $('#kdstat'); if (kd) kd.textContent = B.dwell.length;
        sparkline($('#kdsv'), B.dwell, { unit: ' ms', hint: 'tippe in das Feld…' });
        var sub = $('#kdsvsub');
        if (sub && B.dwell.length >= 3) {
          var avg = B.dwell.reduce(function (a, b) { return a + b; }, 0) / B.dwell.length;
          var f = B.flights.slice(-20);
          var favg = f.length ? Math.round(f.reduce(function (a, b) { return a + b; }, 0) / f.length) : null;
          sub.textContent = '∅ ' + Math.round(avg) + ' ms Haltezeit' + (favg ? ' · ∅ ' + favg + ' ms Zwischen-Anschlag' : '') + ' — nur Zeiten, nie Inhalte';
        }
      }
    }
  }

  function onScrollTick() {
    var h = document.documentElement;
    var p = Math.min(1, (h.scrollTop + innerHeight) / (h.scrollHeight || 1));
    B.scrollSeries.push(Math.round(p * 100));
    if (B.scrollSeries.length > 140) B.scrollSeries.shift();
    sparkline($('#scsv'), B.scrollSeries, { max: 100, min: 0, unit: ' %', fmt: function (v) { return String(Math.round(v)); } });
  }

  function onOrient(e) {
    if (e.alpha == null && e.beta == null && e.gamma == null) return;
    B.tilt = { alpha: e.alpha, beta: e.beta, gamma: e.gamma, got: true };
    var dot = $('#tiltdot'), val = $('#tiltval');
    if (dot) {
      var bx = Math.max(-28, Math.min(28, e.gamma || 0));
      var by = Math.max(-28, Math.min(28, e.beta || 0));
      dot.style.transform = 'translate(' + bx.toFixed(1) + 'px,' + by.toFixed(1) + 'px)';
    }
    if (val) val.textContent = 'α ' + (e.alpha == null ? '—' : Math.round(e.alpha)) + '° · β ' + (e.beta == null ? '—' : Math.round(e.beta)) + '° · γ ' + (e.gamma == null ? '—' : Math.round(e.gamma)) + '°';
    var sub = $('#tiltsub');
    if (sub) sub.textContent = 'Neigung live — dein Handy meldet seine Lage, ohne dass du zustimmen musst? (Nur Volltext-Anzeige hier)';
  }

  function onVisTick() {
    B.totalSecs++;
    if (document.visibilityState === 'visible') B.visibleSecs++;
    ring($('#focusring'), B.visibleSecs / (B.totalSecs || 1), B.visibleSecs / (B.totalSecs || 1) < 0.7 ? 'amber' : '');
    var fs = $('#focussub');
    if (fs) fs.textContent = fmtDE(B.visibleSecs) + ' s von ' + fmtDE(B.totalSecs) + ' s im Tab';
  }

  function onVV() {
    try {
      var z = Math.round((visualViewport.scale || 1) * 100) / 100;
      var box = $('#zbox'), sub = $('#zsub');
      if (box) { box.textContent = z.toFixed(2).replace('.', ',') + '×'; box.style.color = z !== 1 ? 'var(--warn)' : 'var(--muted)'; }
      if (sub) sub.textContent = Math.round(visualViewport.width) + '×' + Math.round(visualViewport.height) + ' px sichtbar' + (z !== 1 ? ' — du bist gezoomt!' : '');
    } catch (e) {}
  }

  /* Heatmap-Overlay ein/aus */
  function toggleHeat() {
    B.heatOn = !B.heatOn;
    if (B.heatCv) B.heatCv.classList.toggle('on', B.heatOn);
    var b = $('#hmbtn');
    if (b) b.textContent = B.heatOn ? 'Heatmap ausblenden' : 'Heatmap einblenden';
  }

  function stop() {
    B.on = false;
    cancelAnimationFrame(B.raf);
    B.listeners.forEach(function (f) { f(); });
    B.listeners = [];
    B.timers.forEach(clearInterval);
    B.timers = [];
    if (B.heatCv && B.heatCv.parentNode) B.heatCv.parentNode.removeChild(B.heatCv);
    B.heatCv = null; B.heatOn = false;
  }

  function start() {
    if (B.on) return;
    B.on = true;
    /* Heatmap-Canvas (Overlay, blockiert keine Bedienung: pointer-events none) */
    var cv = document.createElement('canvas');
    cv.id = 'heatmap';
    document.body.appendChild(cv);
    B.heatCv = cv;
    sizeHeat();
    B.listeners.push(function () { removeEventListener('resize', sizeHeat); });
    addEventListener('resize', sizeHeat);

    var onPoint = function (e) {
      var x = e.clientX, y = e.clientY;
      var now = performance.now();
      if (!B.last || Math.hypot(x - B.last.x, y - B.last.y) >= 6 || e.type === 'pointerdown') {
        B.last = { x: x, y: y };
        B.pts++;
        var st = $('#pmstat'); if (st) st.textContent = fmtDE(B.pts);
        var hs = $('#hmstat'); if (hs) hs.textContent = fmtDE(B.pts) + ' Zeiger-/Touch-Punkte';
        stamp(x, y, e.type === 'pointerdown');
        B.trail.push({ x: x / Math.max(1, innerWidth), y: y / Math.max(1, innerHeight), t: now });
        if (B.trail.length > 600) B.trail.shift();
      }
    };
    ['pointerdown', 'pointermove'].forEach(function (t) {
      addEventListener(t, onPoint, { passive: true });
      B.listeners.push(function () { removeEventListener(t, onPoint); });
    });
    /* Trail alle 500 ms neu zeichnen */
    (function trailLoop() {
      if (!B.on) return;
      drawTrail();
      B.timers.push(setTimeout(trailLoop, 500));
    })();

    /* Tipp-Rhythmus */
    ['keydown', 'keyup'].forEach(function (t) {
      addEventListener(t, onKD);
      B.listeners.push(function () { removeEventListener(t, onKD); });
    });

    /* Scroll-Kurve: 1-Hz-Sampling */
    B.timers.push(setInterval(onScrollTick, 1000));

    /* Fokus-Quote */
    B.timers.push(setInterval(onVisTick, 1000));
    onVisTick();

    /* Lage-Sensor (Mobil); iOS braucht eine Erlaubnis pro Klick */
    var btn = $('#tiltbtn');
    if (typeof DeviceOrientationEvent !== 'undefined') {
      if (typeof DeviceOrientationEvent.requestPermission === 'function') {
        if (btn) { btn.style.display = ''; btn.textContent = 'Sensoren erlauben (iOS)'; }
        var req = function () {
          DeviceOrientationEvent.requestPermission().then(function (s) {
            if (s === 'granted') { addEventListener('deviceorientation', onOrient); B.listeners.push(function () { removeEventListener('deviceorientation', onOrient); }); }
            else { var v = $('#tiltval'); if (v) v.textContent = 'verweigert'; }
          }).catch(function () {});
        };
        if (btn) { btn.addEventListener('click', req); B.listeners.push(function () { btn.removeEventListener('click', req); }); }
      } else {
        addEventListener('deviceorientation', onOrient);
        B.listeners.push(function () { removeEventListener('deviceorientation', onOrient); });
        setTimeout(function () {
          if (!B.tilt.got) { var v = $('#tiltval'); if (v) v.textContent = 'keine Sensordaten (Desktop oder gesperrt)'; }
        }, 3500);
      }
    }

    /* Vibrationstest (Mobil, Nutzergeste) */
    var vb = $('#vibbtn');
    if (vb) {
      var vf = function () { try { navigator.vibrate && navigator.vibrate(120); vb.textContent = navigator.vibrate ? 'ausgelöst (wenn unterstützt)' : 'nicht unterstützt'; } catch (e) {} };
      vb.addEventListener('click', vf);
      B.listeners.push(function () { vb.removeEventListener('click', vf); });
    }

    /* Pinch-Zoom */
    if (window.visualViewport) {
      onVV();
      visualViewport.addEventListener('resize', onVV);
      B.listeners.push(function () { visualViewport.removeEventListener('resize', onVV); });
    }

    /* Heatmap-Umschalter */
    var hb = $('#hmbtn');
    if (hb) { hb.addEventListener('click', toggleHeat); B.listeners.push(function () { hb.removeEventListener('click', toggleHeat); }); }

    /* DevTools-offen-Heuristik färbt den Overlay-Rand — Heatmap startet sichtbar */
    toggleHeat();
    heatFrame();
  }

  /* ---- Export ---- */
  window.Viz = {
    entropyChart: entropyChart,
    sparkline: sparkline,
    ring: ring,
    countUp: countUp,
    fmtDE: fmtDE,
    Behavior: { start: start, stop: stop, toggleHeat: toggleHeat, isHeatOn: function () { return B.heatOn; } }
  };
})();
