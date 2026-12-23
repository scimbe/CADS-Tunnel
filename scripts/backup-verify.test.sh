#!/usr/bin/env bash
# Test: backup-verify.sh meldet JEDEN Fehlschlag (Alarm), auch fehlendes Werkzeug, fehlende
# Passphrase, unerwarteten Abbruch und ein Snapshot ohne Edge-CA -- und bleibt bei einem
# gesunden Snapshot still. Ohne docker, gpg oder Netz (Shims); der Alarm geht an
# CADS_ALERT_CMD statt per SMTP.
#   bash scripts/backup-verify.test.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
FAILS=0
check() { local d="$1"; shift; if "$@"; then echo "ok   - $d"; else echo "FAIL - $d"; FAILS=$((FAILS+1)); fi; }

# --- ein PATH, der nur kennt, was wir hineinlegen
mkbin() { # mkbin <dir> [werkzeug...]  -- Systemwerkzeuge verlinken, Rest nur auf Wunsch
  mkdir -p "$1"
  local u
  for u in gzip seq cp mktemp rm date tr head grep cut chmod ls sort tail basename dirname cat sed awk tar mkdir touch env python3 wc id bash sh printf; do
    p="$(command -v "$u" 2>/dev/null)" && [ -n "$p" ] && ln -sf "$p" "$1/$u"
  done
}
stub() { rm -f "$1/$3"; printf '#!/usr/bin/env bash\n%s\n' "$2" > "$1/$3"; chmod +x "$1/$3"; }

# --- Snapshot-Inhalt (gesund)
mksnap() { # mksnap <dir> [ohne-edge-ca]
  local d="$1" s="$1/s"; mkdir -p "$s/volumes" "$s/c/ct-certs" "$d/shared"
  echo pg > "$s/keycloak.pgdump"; echo db > "$s/control-plane.db"; echo '{}' > "$s/MANIFEST.json"; echo E=1 > "$s/deploy.env"
  echo CERT > "$s/c/ct-certs/fullchain.pem"; tar czf "$s/certs.tar.gz" -C "$s/c" ct-certs
  echo CERT > "$d/shared/edge-cert.der"
  [ "${2:-}" = ohne-edge-ca ] || echo KEY > "$d/shared/edge-ca-key.pem"
  tar czf "$s/volumes/ct-selfhost_shared.tar.gz" -C "$d/shared" .
  rm -rf "$s/c"
  tar czf "$d/snap.tar.gz" -C "$s" .
}

run_verify() { # run_verify <bin> <extra env...> ; Alarm-Datei: $T/alarm
  local bin="$1"; shift
  : > "$T/alarm"
  env -i PATH="$bin" HOME="$T" CADS_BACKUP_PASSFILE="${PASSFILE:-$T/pass}" CADS_TUNNEL_SRC="$T/src" \
    CADS_BACKUP_REPO="$T/repo" CADS_ALERT_CMD="$T/alert.sh" ALERT_OUT="$T/alarm" "$@" \
    bash "$HERE/backup-verify.sh" >"$T/out" 2>&1
}
cat > "$T/alert.sh" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$ALARM" >> "$ALERT_OUT"
SH
chmod +x "$T/alert.sh"
echo pass > "$T/pass"; mkdir -p "$T/src/docker/deploy"; mkdir -p "$T/repo"

# ---- (1) Werkzeug fehlt (gpg): Alarm, Exit 1
mkbin "$T/bin1"; stub "$T/bin1" 'exit 0' docker; stub "$T/bin1" 'exit 0' git
run_verify "$T/bin1"; rc=$?
check "fehlendes gpg: Exit 1" test $rc -eq 1
check "fehlendes gpg: Alarm gesendet" grep -q 'gpg fehlt' "$T/alarm"

# ---- (2) Passphrase fehlt
mkbin "$T/bin2"; stub "$T/bin2" 'exit 0' docker; stub "$T/bin2" 'exit 0' git; stub "$T/bin2" 'exit 0' gpg
PASSFILE="$T/gibtsnicht" run_verify "$T/bin2"; rc=$?
check "fehlende Passphrase: Exit 1" test $rc -eq 1
check "fehlende Passphrase: Alarm gesendet" grep -q 'Keine Passphrase' "$T/alarm"
unset PASSFILE

# ---- Shims fuer den Rest: git "klont" einen Snapshot, gpg "entschluesselt" ihn, docker antwortet
mksnap "$T/good"
mksnap "$T/noca" ohne-edge-ca
mkshims() { # mkshims <bin> <snapdir>
  mkbin "$1"
  stub "$1" "mkdir -p \"\${@: -1}/snapshots\"; : > \"\${@: -1}/snapshots/2026-01-01T000000Z.tar.gz.gpg\"" git
  stub "$1" 'out=""; while [ $# -gt 0 ]; do [ "$1" = "--output" ] && { out="$2"; shift; }; shift; done; cp "'"$2"'/snap.tar.gz" "$out"' gpg
  stub "$1" 'a="$*"
case "$a" in
  *"image inspect"*) exit 0;;
  *pg_restore*) for i in $(seq 25); do echo "1; 0 0 TABLE DATA public t$i keycloak"; done;;
  *" .tables"*) echo "tunnels mesh_ownership channels accounts join_tokens";;
  *integrity_check*) printf "ok\n1\n1\n1\n";;
esac
exit 0' docker
}

# ---- (3) gesunder Snapshot: kein Alarm, Exit 0
mkshims "$T/bin3" "$T/good"
run_verify "$T/bin3"; rc=$?
check "gesunder Snapshot: Exit 0 ($(tail -1 "$T/out" | cut -c1-80))" test $rc -eq 0
check "gesunder Snapshot: kein Alarm" test ! -s "$T/alarm"

# ---- (4) Snapshot ohne Edge-CA-Schluessel: Alarm
mkshims "$T/bin4" "$T/noca"
run_verify "$T/bin4"; rc=$?
check "Snapshot ohne edge-ca-key.pem: Exit 1" test $rc -eq 1
check "Snapshot ohne edge-ca-key.pem: Alarm nennt die Edge-CA" grep -q 'edge-ca-key.pem' "$T/alarm"

# ---- (5) Pflichtdatei fehlt (Volume-Member entfernt)
mksnap "$T/nomember"; mkdir -p "$T/nm" && tar xzf "$T/nomember/snap.tar.gz" -C "$T/nm" && rm "$T/nm/volumes/ct-selfhost_shared.tar.gz" && tar czf "$T/nomember/snap.tar.gz" -C "$T/nm" .
mkshims "$T/bin5" "$T/nomember"
run_verify "$T/bin5"; rc=$?
check "Edge-CA-Volume fehlt im Snapshot: Exit 1 und Alarm" bash -c "[ $rc -eq 1 ] && grep -q 'ct-selfhost_shared' '$T/alarm'"

# ---- (6) unerwarteter Abbruch (set -e) mitten im Lauf: trotzdem Alarm
mkshims "$T/bin6" "$T/good"; stub "$T/bin6" 'exit 9' basename
run_verify "$T/bin6"; rc=$?
check "unerwarteter Abbruch: Exit 1" test $rc -eq 1
check "unerwarteter Abbruch: Alarm gesendet ('unerwartet')" grep -q 'unerwartet' "$T/alarm"

# ---- (7) Alarmweg selbst kaputt: weiterhin Exit 1
echo '#!/usr/bin/env bash
exit 3' > "$T/alert.sh"
run_verify "$T/bin1"; rc=$?
check "Alarmkommando schlaegt fehl: Exit bleibt 1" test $rc -eq 1

# ---- (8) Profil ohne Keycloak (AP-07): der Snapshot traegt keinen Dump und gilt trotzdem als wiederherstellbar;
#      ohne Angabe im Manifest (aeltere Snapshots) und mit "keycloak": true bleibt der Dump Pflicht.
remanifest() { # remanifest <dir> <manifest-json> <dump 0|1>
  mksnap "$1"; mkdir -p "$1/x" && tar xzf "$1/snap.tar.gz" -C "$1/x"
  printf '%s\n' "$2" > "$1/x/MANIFEST.json"
  [ "$3" = 1 ] || rm "$1/x/keycloak.pgdump"
  tar czf "$1/snap.tar.gz" -C "$1/x" .
}
remanifest "$T/nokc" '{"keycloak": false}' 0
mkshims "$T/bin8" "$T/nokc"
run_verify "$T/bin8"; rc=$?
check "Profil ohne Keycloak: Exit 0 ($(tail -1 "$T/out" | cut -c1-90))" test $rc -eq 0
check "Profil ohne Keycloak: kein Alarm" test ! -s "$T/alarm"
check "Profil ohne Keycloak: der Dump wird nicht angefasst (kein pg_restore)" bash -c '! grep -q "TABLE DATA" "$1"' _ "$T/out"

remanifest "$T/oldmanifest" '{}' 0
mkshims "$T/bin9" "$T/oldmanifest"
run_verify "$T/bin9"; rc=$?
check "Manifest ohne Profilangabe und ohne Dump: Exit 1, Meldung nennt keycloak.pgdump" bash -c "[ $rc -eq 1 ] && grep -q 'fehlen Pflichtdateien: keycloak.pgdump' '$T/out'"

remanifest "$T/kctrue" '{"keycloak": true}' 0
mkshims "$T/bin10" "$T/kctrue"
run_verify "$T/bin10"; rc=$?
check "Profil mit Keycloak, Dump fehlt: Exit 1, Meldung nennt keycloak.pgdump" bash -c "[ $rc -eq 1 ] && grep -q 'fehlen Pflichtdateien: keycloak.pgdump' '$T/out'"

remanifest "$T/kcgood" '{"keycloak": true}' 1
mkshims "$T/bin11" "$T/kcgood"
run_verify "$T/bin11"; rc=$?
check "Profil mit Keycloak und Dump: Exit 0, Dump wurde geprueft" bash -c "[ $rc -eq 0 ] && grep -q 'Keycloak-Dump: 25 Tabellen' '$T/out'"

# ---- (10) Ein Ort fuer die Werte: Repository und Empfaenger aus docker/deploy/.env, nichts im Crontab (AP-07)
mkshims "$T/bin12" "$T/good"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$ALARM" >> "$ALERT_OUT"\n' > "$T/alert.sh"; chmod +x "$T/alert.sh"   # (6) hat ihn durch `exit 3` ersetzt
stub "$T/bin12" 'echo "$*" >> "'"$T"'/git.log"; mkdir -p "${@: -1}/snapshots"; : > "${@: -1}/snapshots/2026-01-01T000000Z.tar.gz.gpg"' git
verify_env() { # verify_env <bin> [VAR=wert ...]: ohne CADS_BACKUP_REPO/CADS_RECOVERY_TO in der Umgebung
  local bin="$1"; shift
  : > "$T/alarm"; : > "$T/git.log"
  env -i PATH="$bin" HOME="$T" CADS_BACKUP_PASSFILE="$T/pass" CADS_TUNNEL_SRC="$T/src" CADS_ALERT_CMD="$T/alert.sh" ALERT_OUT="$T/alarm" "$@" \
    bash "$HERE/backup-verify.sh" >"$T/out" 2>&1
}
printf 'CADS_BACKUP_REPO=ssh://backup.example/repo.git\nCADS_RECOVERY_TO=ops@example.org\n' > "$T/src/docker/deploy/.env"
verify_env "$T/bin12"; rc=$?
check "Repository aus der .env: Exit 0" test $rc -eq 0
check "Repository aus der .env: git klont genau diese Adresse" grep -q 'ssh://backup.example/repo.git' "$T/git.log"
verify_env "$T/bin12" CADS_BACKUP_REPO=ssh://other.example/r.git; rc=$?
check "Die Umgebung hat Vorrang vor der .env" grep -q 'ssh://other.example/r.git' "$T/git.log"
: > "$T/src/docker/deploy/.env"
verify_env "$T/bin12"; rc=$?
check "Weder Umgebung noch .env: Exit 1, Alarm nennt CADS_BACKUP_REPO, git wurde nicht gefragt" bash -c "[ $rc -eq 1 ] && grep -q CADS_BACKUP_REPO '$T/alarm' && [ ! -s '$T/git.log' ]"
rm -f "$T/src/docker/deploy/.env"

# ---- (9) Profil-Entscheidung des Backups (lib-backup.sh)
# shellcheck source=./lib-backup.sh
source "$HERE/lib-backup.sh"
printf 'KC_ADMIN_PASSWORD=x\n' > "$T/env.kc"; : > "$T/env.base"
check "Profil: Container da -> Keycloak" test "$(backup_keycloak_profile 1 "$T/env.kc")" = 1
check "Profil: kein Container, .env ohne Keycloak -> Grundprofil" test "$(backup_keycloak_profile 0 "$T/env.base")" = 0
check "Profil: kein Container, aber .env richtet Keycloak ein -> Abbruch statt Snapshot ohne Konten" bash -c 'source "$1"; ! backup_keycloak_profile 0 "$2" >/dev/null' _ "$HERE/lib-backup.sh" "$T/env.kc"

if [ "$FAILS" -ne 0 ]; then echo "$FAILS Test(s) fehlgeschlagen"; exit 1; fi
echo "alle Tests gruen"
