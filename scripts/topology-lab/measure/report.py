#!/usr/bin/env python3
"""Turn the JSON of a measurement run into the tables of the result document (Markdown, German).

  report.py matrix  <out dir plain> <out dir wrap>
  report.py limits  <json> [<json> ...]
  report.py memory  <json> [<json> ...]

It only formats what measure.py wrote; it decides nothing. A cell that did not run is `nicht getestet`.
"""
import json
import sys


def load(path):
    try:
        return json.load(open(path))
    except OSError:
        return []


def cell_text(r):
    if r is None:
        return "nicht getestet"
    v = r["verdict"]
    if v == "pass":
        return "ok"
    if v == "inconclusive":
        return "unentscheidbar (Kontrolle ohne Ergebnis)"
    if v == "fail":
        return "FEHLER: " + "; ".join(r.get("reasons", []))[:140]
    return v


def matrix(dirs):
    by = {}
    for d in dirs:
        for r in load(d):
            by[(r["edge"], r["kind"], r["path"], r["mode"], r.get("negative"))] = r
    print("| Art | Weg | Edge | klassisch (Kontrolle) | mesh-pq (pq-required) | Daten mesh-pq |")
    print("|---|---|---|---|---|---|")
    for kind in ("pipe", "mcp", "forward"):
        for path in ("direct", "relay", "front-door"):
            for edge in ("plain", "wrap"):
                c = by.get((edge, kind, path, "classic", None))
                p = by.get((edge, kind, path, "pq-required", None))
                if p is None and c is None:
                    continue
                data = ""
                if p:
                    if kind == "mcp":
                        data = f"{p.get('calls_ok')}/{p.get('calls')} Aufrufe, p50 {p.get('p50_s')} s, p95 {p.get('p95_s')} s"
                    else:
                        data = (f"{p.get('verified_bytes', 0) / 1048576:.1f} MiB geprüft, Kern-rx/Nutzlast {p.get('core_rx_over_payload')}")
                print(f"| {kind} | {path} | {edge} | {cell_text(c)} | {cell_text(p)} | {data} |")
    print()
    print("| Negativzelle (direct, pipe) | Edge | Ergebnis | Ausgang |")
    print("|---|---|---|---|")
    for (edge, kind, path, mode, neg), r in sorted(by.items(), key=lambda kv: str(kv[0])):
        if neg:
            print(f"| {neg} | {edge} | {r['verdict']} | geprüfte Bytes {r.get('verified_bytes')}, Meldung {str(r.get('refused'))[:90]} |")


def limits(paths):
    for pth in paths:
        for r in load(pth):
            sd = r.get("sessions_detail") or []
            first = sd[0] if sd else {}
            print(f"- {r['cell']}: Urteil {r['verdict']}, geprüft {r.get('verified_bytes', 0) / 1048576:.0f} MiB, Sitzungen des Treibers {r.get('sessions_b')}, "
                  f"Agent-Sitzungen b/a {r.get('agent_stderr', {}).get('opened')}, Ende wegen Grenze {r.get('agent_stderr', {}).get('rekey_end')}, "
                  f"Exit-Codes {r.get('process_rcs')}, Lücken {[s.get('gap_since_prev_end_s') for s in sd[1:]]}, erste Sitzung {first.get('verified')} B in {first.get('up_s')} s")


def memory(paths):
    print("| Pfad | Modus | N | Prozesse | PSS Median idle (KiB) | PSS Median Last (KiB) | PSS max Last | VmHWM max (KiB) | Edge RSS vor/während (KiB) | verbunden |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for pth in paths:
        for r in load(pth):
            def pick(side, phase):
                rows = [m for m in (r.get(side) or {}).get("memory", []) if m.get("phase") == phase and m.get("processes")]
                return rows[-1] if rows else {}
            ia, la = pick("a", "idle"), pick("a", "load")
            ib, lb = pick("b", "idle"), pick("b", "load")
            joined = ((r.get("b") or {}).get("joined") or {})
            ev = (r.get("edge_before") or {}).get("rss_kib"), (r.get("edge_during") or {}).get("rss_kib")
            print(f"| {r['path']} | {r['mode']} | {r['n']} | a {ia.get('processes')} / b {ib.get('processes')} | a {ia.get('pss_kib_median')} / b {ib.get('pss_kib_median')} | "
                  f"a {la.get('pss_kib_median')} / b {lb.get('pss_kib_median')} | a {la.get('pss_kib_max')} / b {lb.get('pss_kib_max')} | "
                  f"a {la.get('hwm_kib_max')} / b {lb.get('hwm_kib_max')} | {ev[0]} / {ev[1]} | {joined.get('open')}/{r['n']} |")


def outage(paths):
    print("| Zelle | Modus | Ausfall (s) | Grant-Ablehnungen a/b | Wiederverbindungs-Zeilen | Sitzungen (Dauer s / Lücke s / erstes Echo s / geprüfte B) | Urteil |")
    print("|---|---|---|---|---|---|---|")
    for pth in paths:
        for r in load(pth):
            sd = r.get("sessions_detail") or []
            ref = r.get("grant_refusals") or {}
            det = "; ".join(f"{s.get('session')}: {s.get('up_s')} / {s.get('gap_since_prev_end_s')} / {s.get('first_echo_s')} / {s.get('verified')}" for s in sd)
            print(f"| {r['cell']} | {r.get('mode')} | {(r.get('outage') or {}).get('seconds')} | {ref.get('a')}/{ref.get('b')} | {r.get('reconnect_lines')} | {det} | {r['verdict']} |")


def long_run(paths):
    for pth in paths:
        r = json.load(open(pth))
        print(f"{r['cell']}: Rate {r['rate']} B/s, Laufzeit {r['seconds']} s, Wanduhr {r['wall_s']} s")
        for mode in ("classic", "pq-required"):
            for s in (r.get(mode) or {}).get("sessions", []):
                print(f"- {mode}: Sitzung {s['session']}: {s['up_s']} s, Exit {s['rc']}, geprüft {s['verified']} B, Lücke {s['gap_since_prev_end_s']} s, Abweichung {s['mismatch_at']}, Suite {s['suite']}")


if __name__ == "__main__":
    cmd, rest = sys.argv[1], sys.argv[2:]
    {"matrix": matrix, "limits": limits, "memory": memory, "outage": outage, "long": long_run}[cmd](rest)
