#!/usr/bin/env bash
# Veroeffentlichung der verschluesselten Snapshots in das Backup-Repository.
# Aus backup-selfhost.sh herausgeloest, damit scripts/backup-selfhost.test.sh die
# Git-Logik gegen lokale Bare-Repositories pruefen kann (ohne docker/gpg).
#
# Erwartet vom aufrufenden Skript: die Funktionen log() und die() (die() beendet).

# backup_publish <repo-url> <clone-dir> <snapshot.tar.gz.gpg> <stamp> <keep>
#
# Jeder Push ersetzt die Historie durch EINEN Commit: die Nutzlast ist
# verschluesselt, git kann sie nicht deltakomprimieren -- eine behaltene Historie
# wuerde das Repository jede Nacht um einen vollen Snapshot wachsen lassen. Die
# behaltenen Snapshots SIND die Historie, begrenzt durch $keep.
#
# Weil dabei bewusst Historie umgeschrieben wird, darf der Push nur das
# ueberschreiben, was dieser Lauf auch GESEHEN hat (#911, #947):
#   * Existiert der Branch nicht (git ls-remote Exit 2), ist es der erste Lauf.
#   * Jeder andere ls-remote-Fehler, ein fehlgeschlagener fetch oder checkout
#     bricht ab -- frueher endete die Kette in `|| true`, und ein kurzer
#     Netz-/Auth-Fehler liess den Lauf mit leerem Clone weitermachen und alle
#     aelteren Snapshots auf dem Remote loeschen.
#   * Der Push nutzt --force-with-lease auf genau den gesehenen Commit (beim
#     ersten Lauf: "Branch darf nicht existieren"); hat sich der Remote
#     inzwischen bewegt, wird er nicht ueberschrieben.
backup_publish() {
  local repo="$1" clone="$2" gpgfile="$3" stamp="$4" keep="$5"
  local out rc=0 seen_sha=""

  out="$(git ls-remote --exit-code "$repo" refs/heads/main 2>/dev/null)" || rc=$?
  case "$rc" in
    0) seen_sha="${out%%[[:space:]]*}"
       [ -n "$seen_sha" ] || die "ls-remote lieferte keinen Commit -- abgebrochen, Remote bleibt unveraendert" ;;
    2) log "Remote-Branch main existiert noch nicht -- erster Lauf" ;;
    *) die "Backup-Repository nicht lesbar (git ls-remote Exit $rc) -- abgebrochen, Remote bleibt unveraendert" ;;
  esac

  log "in das private Repository schieben"
  rm -rf "$clone"; mkdir -p "$clone"
  cd "$clone"
  git init -q -b main
  git remote add origin "$repo"
  if [ -n "$seen_sha" ]; then
    git fetch -q --depth 1 origin main || die "git fetch fehlgeschlagen -- abgebrochen, Remote bleibt unveraendert"
    [ "$(git rev-parse FETCH_HEAD)" = "$seen_sha" ] \
      || die "Remote hat sich waehrend des Laufs bewegt -- abgebrochen, Remote bleibt unveraendert"
    git checkout -q FETCH_HEAD -- . || die "git checkout fehlgeschlagen -- abgebrochen, Remote bleibt unveraendert"
  fi
  mkdir -p snapshots
  cp "$gpgfile" "snapshots/$stamp.tar.gz.gpg"
  ls -1 snapshots/*.tar.gz.gpg 2>/dev/null | sort \
    | awk -v k="$keep" '{ a[NR] = $0 } END { for (i = 1; i <= NR - k; i++) print a[i] }' \
    | xargs -r rm -f
cat > README.md <<EOF
# CADS-Tunnel — verschlüsselte Sicherungen

Automatisch erzeugt von \`scripts/backup-selfhost.sh\` auf $(hostname).
Letzter Lauf: $stamp · aufbewahrt: $keep Snapshots.

**Der Inhalt ist mit GPG (AES-256) verschlüsselt.** Die Passphrase liegt NICHT in
diesem Repository — ohne sie sind diese Dateien unbrauchbar, auch für den, der
Zugriff auf das Repository hat. Das ist beabsichtigt: ein privates Repository ist
zugriffsbeschränkt, nicht verschlüsselt.

## Wiederherstellen

\`\`\`
git clone https://github.com/scimbe/CADS-Tunnel.git
cd CADS-Tunnel
./scripts/restore-selfhost.sh            # neuester Snapshot
./scripts/restore-selfhost.sh <STAMP>    # bestimmter Snapshot
\`\`\`

Das Skript holt die Quellen, entschlüsselt den Snapshot, spielt Datenbanken,
Volumes, Zertifikate und \`.env\` zurück und startet den Stack neu.

## Was enthalten ist

| Datei | Inhalt |
|---|---|
| \`keycloak.pgdump\` | Keycloak-Datenbank (Konten, Realm, Clients) |
| \`control-plane.db\` | Tunnel, Kanäle, Grants, Allowlists |
| \`volumes/*.tar.gz\` | Edge-CA und Agent-Identitäten |
| \`certs.tar.gz\` | BYO-Zertifikate (Portal, Auth) |
| \`deploy.env\` | Deploy-Secrets |
| \`MANIFEST.json\` | Quell-Commit, Release-Pin, laufende Images |
EOF
git add -A
  git -c user.email=backup@bunsenbrenner.org -c user.name="CADS backup" \
      commit -q -m "snapshot $stamp"
  git push -q --force-with-lease="refs/heads/main:$seen_sha" origin HEAD:main \
    || die "push fehlgeschlagen"
  log "gepusht: snapshots/$stamp.tar.gz.gpg"
}
