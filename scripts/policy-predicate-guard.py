#!/usr/bin/env python3
"""Tor gegen eine Regel, die niemand anwendet (#579).

## Warum

Am 18.08. viermal in einer Nacht dieselbe Form getroffen: etwas ist gebaut,
geprueft und dokumentiert -- und nichts Lebendes ruft es auf.

* **#576** `host_auth_required` beantwortete die Frage korrekt, wurde aber nur
  innerhalb eines fremden Zweigs konsultiert. Ohne `CT_EDGE_ADMIN_TOKEN` blieb
  die Fail-Closed-Vorgabe wirkungslos, und ein Test bewies weiter die Regel.
* **#578** `is_authorized` trug den Kommentar "the authorization gate for
  capability access to a shared tunnel" und hatte null Produktionsaufrufer;
  gegated wurde an drei anderen Stellen mit je eigener Kopie derselben Regel.
* **#560** drei ausgelieferte Kanal-Mechanismen, im Betrieb nie ausgeuebt.
* **#225** `convene_with_policy`, alle 17 Aufrufer in der eigenen Datei.

Und **#248** sagt es schon im Juli woertlich: "real, tested library code, but
never wired into the actual CLI flow". Die Klasse ist also nicht neu, sie wurde
nur jedes Mal von Hand gefunden.

## Was geprueft wird

Praedikate, deren Name sie als Regel ausweist (`*_required`, `*_allowed`,
`*_enabled`, `*_ok`, `*_permitted`, `*_gating`, `is_*`), eingestuft je Treffer
gegen die echten `#[cfg(test)]`-Spannen. Ein Praedikat, dessen einzige Aufrufer
Tests sind, ist genau die obige Form.

## Ausfallrichtung

Gescheitert wird, wenn die Menge **waechst** -- also etwas neu unerreichbar
wird. Eine Grundlinie listet den heutigen Stand mit je einem Grund. Verschwindet
ein Eintrag, ist das kein Fehler (jemand hat ihn angeschlossen), wird aber
gemeldet, damit die Grundlinie nicht verwildert.

Diese Richtung ist bewusst: eine handgepflegte Grundlinie altert, aber sie altert
nur ins Harmlose. Der gefaehrliche Fall -- ein neuer toter Waechter rutscht durch
-- ist der, der scheitert.

Bodenschwelle: findet der Erkenner zu wenige Praedikate, ist er kaputt, und ein
leeres Ergebnis liest sich sonst exakt wie ein sauberes.
"""
import re
import sys
import pathlib
import importlib.util

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent
BASELINE = HERE / "policy-predicates.baseline"

# Untergrenzen. Beide sind Aussagen ueber den ERKENNER, nicht ueber den Code:
# unterschreitet er sie, hat er aufgehoert zu greifen, und sein Schweigen waere
# von einem sauberen Lauf nicht zu unterscheiden.
MIN_PREDICATES = 25
MIN_FILES_WITH_TEST_SPANS = 10

spec = importlib.util.spec_from_file_location("survey", HERE / "reachability-survey.py")
survey = importlib.util.module_from_spec(spec)
spec.loader.exec_module(survey)

DECL = re.compile(
    r'^\s*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?fn\s+'
    r'([a-z_]*(?:_required|_allowed|_enabled|_ok|_permitted|_gating|is_[a-z_]+))\s*\('
)


# Aussage ueber den ERKENNER: welche cfg-Attribute reinen Testcode kennzeichnen. Ein
# Testmodul hinter `#[cfg(all(test, feature = "ct-wrap"))]` galt als Produktionscode, und
# eine Testfunktion mit `is_` im Namen zaehlte als Regel ohne Aufrufer (ct-wrap, Runde 2).
# Umgekehrt darf `any(test, ...)` oder `not(test)` nie als Test gelten: dort steht Code,
# der auch im Betrieb laeuft, und seine Aufrufe sind echte Aufrufer.
CFG_CASES = [
    ('#[cfg(test)]', True),
    ('#[cfg(all(test, feature = "ct-wrap"))]', True),
    ('#[cfg(all(feature = "ct-wrap", test))]', True),
    ('#[cfg(all(test, not(target_os = "windows")))]', True),
    ('#[cfg(any(test, feature = "x"))]', False),
    ('#[cfg(not(test))]', False),
    ('#[cfg(all(not(test), unix))]', False),
    ('#[cfg(all(any(test, a), b))]', False),
    ('#[cfg(feature = "test")]', False),
]


def code_only(lines):
    """Per line: the Rust CODE, with comments and string/char literals blanked out.

    A predicate name followed by `(` inside a `// comment`, a `/* block */` or a string is not
    a call (a doc comment saying "see host_auth_required(...)" made a dead predicate look
    wired). Handles `//`, non-nested `/* */`, "..." with escapes (also across lines), r#"..."#
    raw strings and the char literal '"'. Line numbers are preserved.
    """
    out = []
    in_block = False
    in_str = False
    raw_hashes = None
    for line in lines:
        buf = []
        i, n = 0, len(line)
        while i < n:
            c = line[i]
            two = line[i:i + 2]
            if in_block:
                if two == "*/":
                    in_block = False
                    i += 2
                else:
                    i += 1
                continue
            if raw_hashes is not None:
                if line.startswith('"' + "#" * raw_hashes, i):
                    i += 1 + raw_hashes
                    raw_hashes = None
                else:
                    i += 1
                continue
            if in_str:
                if c == "\\":
                    i += 2
                elif c == '"':
                    in_str = False
                    i += 1
                else:
                    i += 1
                continue
            if two == "//":
                break
            if two == "/*":
                in_block = True
                i += 2
                continue
            if line.startswith("'\"'", i):
                i += 3
                continue
            m = re.match(r'b?r(#*)"', line[i:])
            if m and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                raw_hashes = len(m.group(1))
                i += m.end()
                continue
            if c == '"':
                in_str = True
                i += 1
                continue
            buf.append(c)
            i += 1
        out.append("".join(buf))
    return out


def main() -> int:
    for attr, want in CFG_CASES:
        if survey.is_test_only_cfg(attr) != want:
            print(f"FEHLER: Test-Einstufung von {attr!r} ist {not want}, erwartet {want}.", file=sys.stderr)
            return 2
    root = REPO / "crates"
    files = sorted(root.rglob("*.rs"))
    spanned = sum(1 for p in files if survey.test_spans(p))
    if spanned < MIN_FILES_WITH_TEST_SPANS:
        print(
            f"FEHLER: nur {spanned} Dateien mit #[cfg(test)]-Spannen erkannt "
            f"(erwartet >= {MIN_FILES_WITH_TEST_SPANS}). Die Test-Einstufung greift nicht, "
            "also waere jedes Ergebnis dieses Laufs bedeutungslos.",
            file=sys.stderr,
        )
        return 2

    # Files that are ENTIRELY test code even though an inline #[cfg(test)] span
    # scan of THEM finds nothing: declared `#[cfg(test)] mod x;` in a parent
    # (test_only_files), or a crate-level `tests/` integration-test binary
    # (Cargo convention, no marker of its own either). A predicate declared in
    # one of these is test-only by construction; counting it as production
    # code is exactly the "rule nobody applies" case #579 exists to catch
    # (#952).
    test_only = survey.test_only_files([str(root)])
    files = [
        p
        for p in files
        if str(p.resolve()) not in test_only and "tests" not in p.relative_to(REPO).parts
    ]

    decls = {}
    dup_names = set()
    for p in files:
        try:
            lines = p.read_text(errors="replace").splitlines()
        except OSError:
            continue
        spans = survey.test_spans(p)
        for i, line in enumerate(lines, 1):
            m = DECL.match(line)
            if not m or any(a <= i <= b for a, b in spans):
                continue
            if m.group(1) in decls:
                dup_names.add(m.group(1))
            decls[m.group(1)] = f"{p.relative_to(REPO)}:{i}"

    if len(decls) < MIN_PREDICATES:
        print(
            f"FEHLER: nur {len(decls)} Politik-Praedikate gefunden (erwartet >= "
            f"{MIN_PREDICATES}). Der Erkenner greift nicht mehr -- vermutlich hat sich die "
            "Namensform oder die Signaturschreibweise geaendert.",
            file=sys.stderr,
        )
        return 2

    prod_calls = dict.fromkeys(decls, 0)
    for p in files:
        try:
            lines = p.read_text(errors="replace").splitlines()
        except OSError:
            continue
        spans = survey.test_spans(p)
        for i, line in enumerate(code_only(lines), 1):
            if any(a <= i <= b for a, b in spans) or DECL.match(line):
                continue
            for n in decls:
                if re.search(rf'\b{re.escape(n)}\s*\(', line):
                    prod_calls[n] += 1

    unreachable = {n for n, c in prod_calls.items() if c == 0}
    if dup_names:
        # The call count is per bare name: a call to any same-named function counts for all of
        # them, so a dead twin can hide behind a live one. Not a failure (the baseline is by
        # name too), but say so instead of staying silent.
        print(f"Hinweis: {len(dup_names)} Name(n) mehrfach deklariert, Aufrufe werden je Name "
              f"gezaehlt (ein toter Zwilling kann sich verstecken): {', '.join(sorted(dup_names))}")

    known = {}
    if BASELINE.exists():
        for raw in BASELINE.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            name, _, why = line.partition("#")
            known[name.strip()] = why.strip()

    new = sorted(unreachable - set(known))
    gone = sorted(set(known) - unreachable)

    print(f"Politik-Praedikate: {len(decls)}   ohne Produktionsaufrufer: {len(unreachable)}")
    for n in gone:
        print(f"  ANGESCHLOSSEN (aus der Grundlinie streichen): {n}  -- {known[n]}")
    if not new:
        print("Keine neue Regel ohne Anwender.")
        return 0

    print("", file=sys.stderr)
    print(
        "FEHLER: neue Regel(n) ohne einen einzigen Produktionsaufrufer -- gebaut und "
        "geprueft, aber nichts Lebendes ruft sie (#579):",
        file=sys.stderr,
    )
    for n in new:
        print(f"  {n}  ({decls[n]})", file=sys.stderr)
    print(
        "\nEntweder anschliessen, oder mit einer Begruendung in "
        f"{BASELINE.relative_to(REPO)} eintragen. Ein Test, der die Regel belegt, ist "
        "KEINE Begruendung -- er beweist die Regel, nicht ihre Anwendung.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
