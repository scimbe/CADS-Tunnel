#!/usr/bin/env bash
# Gepinntes Hilfs-Image fuer Backup, Verify und Restore (#1029).
#
# Vorher lief jeder Schritt in `alpine` mit `apk add -q sqlite` -- der naechtliche
# Lauf brauchte also den Alpine-Paketspiegel und aenderte sein Verhalten mit jeder
# neuen sqlite-Version. Jetzt kommt sqlite3 fertig im Image, das ueber seinen
# Digest festgelegt ist; zur Laufzeit wird nichts mehr installiert und kein
# Netz benoetigt (die Container laufen mit --network none).
#
# keinos/sqlite3:3.48.0 (Alpine-Basis, busybox tar/sh/cp/chgrp, sqlite 3.48.0,
# multi-arch). Der Digest ist der des Image-Index. Aktualisieren: neuen Tag auf
# einem Rechner mit Netz pruefen (`docker buildx imagetools inspect <tag>`), Digest
# hier ersetzen, scripts/check-pinned-images.py und die Backup-Tests laufen lassen.
# Das Image muss einmalig vorab gezogen sein (`docker pull "$BACKUP_HELPER_IMAGE"`);
# das ist der einzige Netzzugriff und er ist ein Pull, kein Paketinstall.
BACKUP_HELPER_IMAGE="${CADS_BACKUP_HELPER_IMAGE:-keinos/sqlite3@sha256:6c2db786103f36959be35c4606826d73cc3fa96f3918e612ef89d86af5ec3761}"

# backup_helper_run <docker-run-args...> -- <sh -c Skript...>
# Das Image startet sonst als Benutzer `sqlite` mit sqlite3 als Entrypoint; die
# bisherigen Schritte liefen als root in einer Shell (Volume-Rechte, chgrp).
backup_helper_run() {
  docker run --rm --network none --user 0 --entrypoint sh "$@"
}
