#!/usr/bin/env bash
# Taeglicher Abhaengigkeits-Audit mit Issue-Pflege (aufgerufen von .github/workflows/security-audit.yml).
#
# Prueft jede Cargo.lock mit `cargo audit` und jede package-lock.json mit `npm audit
# --audit-level=high`. Gefundene Schwachstellen (keine blossen "unmaintained"/"yanked"-
# Warnungen) landen in EINEM Issue; sind alle Lockfiles sauber, wird ein offenes Issue
# mit Kommentar geschlossen. Die Ignore-Liste in .cargo/audit.toml gilt unveraendert,
# weil cargo-audit vom Repo-Wurzelverzeichnis aus laeuft.
#
# Aufruf:   scripts/audit-issue.sh [--dry-run]
#   --dry-run   nichts bei GitHub anlegen/aendern; Issue-Text bzw. Aktion auf stdout.
# Umgebung: AUDIT_CARGO_LOCKS / AUDIT_NPM_LOCKS (zeilengetrennte Pfade) ersetzen die
#           Suche per `git ls-files` (fuer lokale Tests gegen alte Lockfiles).
# Exit:     0 = sauber, 1 = Schwachstellen gefunden, 2 = Werkzeugfehler (nie "sauber").
set -euo pipefail

DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1

TITLE="Sicherheits-Update nötig: Abhängigkeiten mit bekannten Schwachstellen"
LABEL="security-deps"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ROWS="$WORK/rows.md"
: > "$ROWS"

cd "$(git rev-parse --show-toplevel)"

cargo_locks="${AUDIT_CARGO_LOCKS-$(git ls-files '*Cargo.lock')}"
npm_locks="${AUDIT_NPM_LOCKS-$(git ls-files '*package-lock.json')}"

# Zellen duerfen kein '|' enthalten (Markdown-Tabelle).
cell() { tr '|\n' '/ '; }

while IFS= read -r lock; do
  [ -n "$lock" ] || continue
  out="$WORK/cargo.json"
  # cargo audit endet mit 1, sobald es Schwachstellen findet; ob der Lauf selbst
  # gelang, entscheidet allein, ob gueltiges JSON mit .vulnerabilities vorliegt.
  cargo audit -f "$lock" --json > "$out" 2> "$WORK/cargo.err" || true
  if ! jq -e '.vulnerabilities.list' "$out" > /dev/null 2>&1; then
    echo "FEHLER: cargo audit für $lock lieferte kein auswertbares Ergebnis:" >&2
    head -c 2000 "$WORK/cargo.err" >&2
    exit 2
  fi
  jq -r --arg lock "$lock" '
    .vulnerabilities.list[]
    | [ "`" + $lock + "`", "`" + .package.name + "`", .package.version, .advisory.id,
        (.advisory.title | gsub("[|\n]"; " ")),
        ((.versions.patched | join(", ")) | if . == "" then "kein Fix veröffentlicht" else . end) ]
    | "| " + join(" | ") + " |"' "$out" >> "$ROWS"
done <<< "$cargo_locks"

while IFS= read -r lock; do
  [ -n "$lock" ] || continue
  dir="$(dirname "$lock")"
  out="$WORK/npm.json"
  (cd "$dir" && npm audit --package-lock-only --audit-level=high --json) > "$out" 2> "$WORK/npm.err" || true
  if ! jq -e '.vulnerabilities' "$out" > /dev/null 2>&1; then
    echo "FEHLER: npm audit für $lock lieferte kein auswertbares Ergebnis:" >&2
    head -c 2000 "$out" "$WORK/npm.err" >&2
    exit 2
  fi
  jq -r --arg lock "$lock" '
    .vulnerabilities | to_entries[] | .value
    | select(.severity == "high" or .severity == "critical")
    | [ "`" + $lock + "`", "`" + .name + "`", (.range // "?"),
        ([.via[] | if type == "object" then (.url // "" | sub(".*/"; "")) else empty end]
           | map(select(. != "")) | join(", ") | if . == "" then "über Abhängigkeit" else . end),
        ((.severity) + ": " + ([.via[] | if type == "object" then .title else empty end]
           | join("; ") | gsub("[|\n]"; " ")  | if . == ": " then "" else . end)),
        (if .fixAvailable == true then "npm audit fix"
         elif (.fixAvailable | type) == "object" then (.fixAvailable.name + " " + .fixAvailable.version)
         else "kein Fix verfügbar" end) ]
    | "| " + join(" | ") + " |"' "$out" >> "$ROWS"
done <<< "$npm_locks"

# gh nur, wenn wirklich geschrieben wird.
find_issue() {
  gh issue list --label "$LABEL" --state open --limit 100 --json number,title \
    --jq "map(select(.title == \"$TITLE\")) | .[0].number // empty"
}

RUN_URL=""
[ -n "${GITHUB_SERVER_URL:-}" ] && RUN_URL="${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}"

if [ -s "$ROWS" ]; then
  BODY="$WORK/body.md"
  {
    echo "Der tägliche Abhängigkeits-Audit hat **Schwachstellen mit bekannter Sicherheitslücke** in den Lockfiles gefunden."
    echo "Bitte die betroffenen Abhängigkeiten auf die jeweils korrigierte Version aktualisieren"
    echo "(z. B. \`cargo update -p <crate> --precise <Version>\` bzw. \`npm audit fix\`), den Audit lokal erneut"
    echo "laufen lassen und das Ergebnis per PR einbringen. Dieses Issue schließt sich selbst, sobald der nächste"
    echo "Lauf sauber ist."
    echo
    echo "| Lockfile | Paket | Version | Advisory | Titel | Korrigiert in |"
    echo "|---|---|---|---|---|---|"
    sort -u "$ROWS"
    echo
    echo "Reine Wartungs-Warnungen (\`unmaintained\`, \`yanked\`) sind hier nicht aufgeführt; Ausnahmen mit Ablaufdatum stehen in \`.cargo/audit.toml\`."
    echo
    echo "_Stand: $(date -u +%Y-%m-%dT%H:%MZ)${RUN_URL:+ · Lauf: $RUN_URL}_"
  } > "$BODY"

  if [ "$DRY_RUN" = 1 ]; then
    echo "[dry-run] Aktion: Issue anlegen oder aktualisieren"
    echo "[dry-run] Titel: $TITLE"
    echo "[dry-run] Label: $LABEL"
    echo "[dry-run] ---- Body ----"
    cat "$BODY"
  else
    gh label create "$LABEL" --color B60205 \
      --description "Abhängigkeiten mit bekannten Schwachstellen" 2> /dev/null || true
    n="$(find_issue)"
    if [ -n "$n" ]; then
      gh issue edit "$n" --body-file "$BODY"
      echo "Issue #$n aktualisiert."
    else
      gh issue create --title "$TITLE" --label "$LABEL" --body-file "$BODY"
    fi
  fi
  echo "Schwachstellen gefunden: $(sort -u "$ROWS" | wc -l | tr -d ' ')" >&2
  exit 1
fi

echo "Keine Schwachstellen in den Lockfiles."
if [ "$DRY_RUN" = 1 ]; then
  echo "[dry-run] Aktion: offenes Issue \"$TITLE\" mit Kommentar schliessen (falls vorhanden)"
else
  n="$(find_issue)"
  if [ -n "$n" ]; then
    gh issue close "$n" --comment "Der tägliche Abhängigkeits-Audit ist sauber${RUN_URL:+ ($RUN_URL)}; keine bekannten Schwachstellen mehr. Issue wird geschlossen."
    echo "Issue #$n geschlossen."
  fi
fi
