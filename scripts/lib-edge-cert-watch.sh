#!/usr/bin/env bash
# Ablauf-Wächter für die Leaf-Zertifikate des Edge (#1041).
#
# Der Edge stellt seine 90-Tage-Leafs beim Start aus und backt sie in die Acceptor
# ein; im Prozess wird nicht rotiert. Ein Edge, der länger als 90 Tage ohne Neustart
# läuft, präsentiert danach abgelaufene Zertifikate -- alle Agenten und Clients, die
# das Zertifikat prüfen, brechen dann gleichzeitig weg. Vorher sagt es niemand.
# Der Edge exportiert dafür ct_edge_leaf_cert_seconds_left (negativ = abgelaufen).
#
# edge_cert_alarm <metrics-text> [min-tage]
#   Gibt bei Handlungsbedarf EINE Alarmzeile aus, sonst nichts. Rückgabe immer 0.
#   Fehlt das Gauge, ist das ein Befund und kein Freispruch (wie bei den übrigen
#   Gauges des Wächters): die Prüfung kann nicht laufen.
edge_cert_alarm() {
  local met="$1" min_days="${2:-14}" left days
  left=$(printf '%s\n' "$met" | awk '/^ct_edge_leaf_cert_seconds_left /{print $2; exit}')
  if [ -z "$left" ]; then
    printf '%s\n' "Der laufende Edge kennt 'ct_edge_leaf_cert_seconds_left' nicht (Stand vor #1041). Die Restlaufzeit seiner Leaf-Zertifikate kann deshalb NICHT geprueft werden -- kein Freispruch, sondern eine fehlende Pruefung. Abhilfe: Edge neu ausrollen."
    return 0
  fi
  left=${left%.*}
  case "$left" in ''|*[!0-9-]*) printf '%s\n' "ct_edge_leaf_cert_seconds_left hat keinen lesbaren Wert ('$left') -- Restlaufzeit der Edge-Zertifikate NICHT geprueft."; return 0;; esac
  if [ "$left" -lt 0 ]; then
    printf '%s\n' "Die Leaf-Zertifikate des Edge sind ABGELAUFEN (seit $(( -left / 3600 )) h). Clients und Agenten, die sie pruefen, werden abgewiesen. Sofort den Edge neu starten bzw. neu ausrollen (stellt neue Leafs aus)."
  elif [ "$left" -lt $(( min_days * 86400 )) ]; then
    days=$(( left / 86400 ))
    printf '%s\n' "Die Leaf-Zertifikate des Edge laufen in ${days} Tag(en) ab (Schwelle ${min_days} Tage, CT_EDGE_CERT_MIN_DAYS). Sie werden nur beim Start ausgestellt und im Prozess nicht rotiert (#1041): den Edge vor Ablauf neu starten bzw. neu ausrollen. Danach steht der Wert wieder bei ca. 90 Tagen."
  fi
  return 0
}
