# ct-wrap: Drehbuch für das Demo-Video

Dieses Drehbuch gehört zum Aufnahmeskript
[`scripts/ct-wrap-e2e/demo-aufnahme.sh`](../../scripts/ct-wrap-e2e/demo-aufnahme.sh).
Das Skript nimmt die Szenen 1 bis 6 im Terminal auf (asciinema) und Szene 7 im
Browser (Playwright-Video). Der Sprechtext wird danach über die Aufnahme gelegt.

**Regel für das Video: keine Attrappen.** Jede Zeile auf dem Bildschirm stammt von
einem echten Prozess auf dem Testbed: Control-Plane und Edge aus diesem Repository,
ein PostgreSQL-Server als Altdienst, `ct-agent` auf beiden Seiten, `psql` als
Altanwendung, Chromium als Browser. Das Skript spielt nichts aus einer Datei ab.
Zeilen, die das Skript selbst schreibt, beginnen mit `#` (Szenentitel, Messwert).

| | |
|---|---|
| Sprecher | „Thomas“ |
| Sprache | Deutsch, kurze Sätze, keine Dehnung |
| Länge | Terminal etwa 2,5 Minuten, Browser etwa 45 Sekunden; die Pausen im Skript geben dem Sprechtext je Szene seine Zeit |
| Bild | `ct-wrap-demo.cast` (118 × 34 Zeichen), `ct-wrap-demo-browser.webm` (1280 × 720) |
| Rollen im Bild | `anbieter$` betreibt den Dienst, `nutzer$` ist die eingeladene Person |

## Aufnahme

```bash
CT_AGENT_REPO=/pfad/zu/ct-agent scripts/ct-wrap-e2e/demo-aufnahme.sh          # beide Teile
CT_AGENT_REPO=/pfad/zu/ct-agent scripts/ct-wrap-e2e/demo-aufnahme.sh terminal # nur Szene 1–6
CT_AGENT_REPO=/pfad/zu/ct-agent scripts/ct-wrap-e2e/demo-aufnahme.sh browser  # nur Szene 7
```

Voraussetzungen: ein gebauter `ct-agent` (`cargo build --release -p ct-agent`),
`asciinema`, `docker` mit dem Image `postgres:16`, `psql`, `python3`, `openssl`; für
den Browser-Teil `node` ab 22, `wasm-bindgen` und das Chromium des in
`ct-agent/wasm/tests` festgelegten `playwright-core`. Die Aufnahmen liegen danach in
`target/ct-wrap-demo/` (anderer Ort: `DEMO_OUT`). `DEMO_PACE=0` ist ein Probelauf
ohne Pausen.

Neben jeder Aufnahme schreibt das Skript eine Datei `*.facts.txt`: Zeitpunkt, Stand
der beiden Repositories, die Ereigniszeile der Sitzung, die gemessene Zeit des
Widerrufs und die Prüfungen der Aufnahme. Schlägt eine Prüfung fehl, endet das
Skript mit Status 1 und legt die Aufnahme als `*.failed.*` ab. So eine Aufnahme
kommt nicht ins Video.

Kanal-ID, Fingerprint, Einladungscode und Ports sind bei jeder Aufnahme andere. Die
„erwarteten Ausgaben“ unten zeigen die Form; `…` steht für gekürzte Werte.

Auf dem Testbed laufen beide Seiten auf einem Host, mit getrenntem
Benutzerverzeichnis je Rolle. Deshalb steht bei `wrap` die Option `--map`: Der Port
des Dienstes ist auf diesem Host schon belegt. Auf einem eigenen Rechner tippt die
Nutzerin nur `ct-agent wrap '<Code>'`. Die Adressen von Control-Plane und Edge sind
für den Anbieter als `CT_WRAP_CONTROL_PLANE`, `CT_WRAP_EDGE` und `CT_WRAP_EDGE_CA`
gesetzt, wie im [Quickstart für Anbieter](quickstart-provider.md) beschrieben.

## Szene 1: Der Altdienst

**Bild.** Der Anbieter fragt seine Datenbank direkt ab.

```bash
anbieter$ psql "host=127.0.0.1 port=23905 dbname=lager user=lager" -c 'select artikel, bestand from lager order by 1' -c 'show ssl'
```

**Erwartete Ausgabe.**

```text
   artikel   | bestand
-------------+---------
 Mutter M4   |     950
 Scheibe 4,3 |    3100
 Schraube M4 |    1200
(3 rows)

 ssl
-----
 off
(1 row)
```

**Thomas.**
„Das ist ein Altdienst. Eine Datenbank, wie sie in vielen Betrieben läuft. Sie
spricht ihr Protokoll im Klartext. Sie hört nur auf dem eigenen Rechner. Wir fassen
sie nicht an. Kein Update. Keine neue Konfiguration.“

## Szene 2: expose

**Bild.** Ein Befehl auf dem Host des Dienstes. Er läuft weiter.

```bash
anbieter$ ct-agent expose 127.0.0.1:23905 --name lager &
```

**Erwartete Ausgabe** (gekürzt).

```text
channel      39c88ff9…
fingerprint  hhei7-6k7mn-wioy2-xaznq
suite        ct-e2e/1 (X25519 + ML-KEM-768), grants Ed25519 + ML-DSA-65
listen       127.0.0.1:0 (UDP), no address is advertised (members come through the relay)
relay        127.0.0.1:23903 (1 pinned CA)
service      lager (tcp) -> 127.0.0.1:23905
ct-agent expose: serving lager
ct-agent expose: channel published at http://127.0.0.1:23900
ctw1-…
```

**Thomas.**
„Ein Befehl. `expose`. Der Agent erzeugt die Schlüssel auf diesem Rechner. Hier
steht die Suite: X25519 und ML-KEM-768. Klassisch und quantenfest, beides zusammen.
Der Agent öffnet keinen Port nach außen. Er meldet den Kanal an und wartet am
Relay. Merken Sie sich den Fingerprint. Er gehört zu genau diesem Kanal.“

## Szene 3: Einladung

**Bild.** Der Anbieter stellt einen Code für eine Person aus.

```bash
anbieter$ ct-agent expose invite lager --label alice --valid 1h | tee code.txt
```

**Erwartete Ausgabe.**

```text
invitation b856ad91e5cb for channel hhei7-6k7mn-wioy2-xaznq
redeem within 3600 s; the grant is then valid for 90 days
hand this code over out of band; it works once:
ctw1-…
```

**Thomas.**
„Jetzt die Einladung. Ein Code für Alice. Er gilt eine Stunde. Er gilt genau
einmal. Im Code steckt die Kennung des Kanals. Und ein Geheimnis, das nur einmal
funktioniert. Behandeln Sie den Code wie ein Passwort. Geben Sie ihn auf einem
eigenen Weg weiter. Nicht über den Betreiber des Netzes.“

## Szene 4: wrap

**Bild.** Die Nutzerin löst den Code ein. Danach der Status.

```bash
nutzer$ ct-agent wrap 'ctw1-…' --name lager --map lager=23906 &
nutzer$ ct-agent wrap status
```

**Erwartete Ausgabe** (gekürzt).

```text
ct-agent expose: invitation b856ad91e5cb redeemed by holder 92c83e42e205
joined channel hhei7-6k7mn-wioy2-xaznq as lager
compare this fingerprint with the one the provider shows (`ct-agent expose show`): hhei7-6k7mn-wioy2-xaznq
ct-agent wrap: lager (tcp) on 127.0.0.1:23906
ct-agent event: pq_e2e_established channel=39c88ff95f636c87 hop_key_exchange=X25519MLKEM768 path=relay peer=127.0.0.1:23903 side=wrap suite=ct-e2e/1

lager: channel hhei7-6k7mn-wioy2-xaznq
  running (pid …), connected 127.0.0.1:23903
  hop: X25519MLKEM768 (required), path relay; end to end: ct-e2e/1; …
```

**Thomas.**
„Alice tippt einen Befehl. `wrap` und den Code. Kein Konto. Kein Zertifikat. Ihr
Agent prüft das Manifest gegen den Code. Er erzeugt eigene Schlüssel. Der Anbieter
stellt ihr die Berechtigung aus, auf seinem Rechner. Der Fingerprint ist derselbe
wie beim Anbieter. Und hier das Ereignis: Die Sitzung steht. Ende zu Ende, Suite
ct-e2e/1. Sie läuft über das Relay. Das Relay sieht nur Chiffrat.“

## Szene 5: Die Altanwendung

**Bild.** `psql`, unverändert, liest und schreibt über den Kanal.

```bash
nutzer$ psql "host=127.0.0.1 port=23906 dbname=lager user=lager" -c 'select artikel, bestand from lager order by 1'
nutzer$ psql "host=127.0.0.1 port=23906 dbname=lager user=lager" -c "update lager set bestand = bestand - 1 where artikel = 'Schraube M4' returning artikel, bestand"
```

**Erwartete Ausgabe.**

```text
   artikel   | bestand
-------------+---------
 Mutter M4   |     950
 Scheibe 4,3 |    3100
 Schraube M4 |    1200
(3 rows)

   artikel   | bestand
-------------+---------
 Schraube M4 |    1199
(1 row)

UPDATE 1
```

Dazwischen meldet `expose` je Verbindung eine Zeile `ct-agent event: wrap_stream …`.

**Thomas.**
„Jetzt die Altanwendung. Dasselbe `psql` wie eben. Nur das Ziel ist ein anderes:
ein Port auf Alices Rechner. Die Anwendung merkt nichts. Die Datenbank merkt
nichts. Dazwischen liegt der Kanal. Wer heute mitschneidet, kann die Daten auch
später nicht lesen. Auch nicht mit einem Quantenrechner.“

## Szene 6: Widerruf

**Bild.** Der Anbieter sieht die Mitglieder und entzieht Alice den Zugang. Danach
versucht die Nutzerin es noch einmal.

```bash
anbieter$ ct-agent expose members lager
anbieter$ ct-agent expose revoke lager b856ad91e5cb
nutzer$ psql "host=127.0.0.1 port=23906 dbname=lager user=lager" -c 'select count(*) from lager'
nutzer$ ct-agent wrap run lager --map lager=23906; echo "Exit-Status $?"
```

**Erwartete Ausgabe** (gekürzt).

```text
ID            STATE      HOLDER            EXPIRES     LABEL
7117ae5c1308  invited    -                 -
b856ad91e5cb  member     92c83e42e205d565  89d         alice

grant of b856ad91e5cb revoked; a running expose ends the session within two seconds
ct-agent expose: session of member 92c83e42e205d565 ended (revoked)
ct-agent wrap: this member's grant was revoked
# gemessen: wrap endete 3.13 s nach dem Widerruf, Exit-Status 77

psql: error: connection to server at "127.0.0.1", port 23906 failed: Connection refused

ct-agent wrap: this member's grant was revoked
Exit-Status 77
```

Die Zeile `# gemessen: …` schreibt das Skript; die Zahl misst es bei jeder Aufnahme
neu (auf dem Testbed zwischen 1,5 und 3,2 Sekunden). Die Prüfung der Aufnahme verlangt höchstens 10 Sekunden und den Status 77.

**Thomas.**
„Alice verlässt das Projekt. Der Anbieter sieht seine Mitglieder. Ein Befehl:
`revoke`. Die laufende Sitzung endet nach wenigen Sekunden. Die gemessene Zeit
steht im Bild. Alices Agent beendet sich selbst. Die Anwendung erreicht nichts mehr.
Ein neuer Versuch scheitert sofort. Die Berechtigung ist widerrufen. Der Dienst
selbst lief die ganze Zeit weiter. Unverändert.“

## Szene 7: Der Browserweg

**Bild.** Playwright-Video, nur das Browserfenster. Vorher startet das Skript, ohne
dass es im Bild ist, die Referenz-Webanwendung (Cookie-Login, Formular, laufende
Ereignisse) und den Anbieter:

```bash
ct-agent expose --web 127.0.0.1:<app> --web-listen 127.0.0.1:<port> \
    --web-tls-cert cert.pem --web-tls-key key.pem --web-origin https://127.0.0.1:<port>
```

Ablauf im Bild:

1. Der Browser öffnet den Einladungslink `https://127.0.0.1:<port>/#ctw1-…`. Die
   Seite lädt die Shell, löst die Einladung ein und zeigt das Login der Anwendung.
2. Anmeldung als `alice`. Die Startseite zeigt den Namen, die Antwort der API und
   einen Zähler, der mit jedem Ereignis vom Server weiterläuft.
3. Der Anbieter widerruft das Mitglied (`ct-agent expose revoke`, nicht im Bild).
   Der Zähler bleibt stehen.
4. Die Seite wird neu geladen. Die Anwendung ist nicht mehr erreichbar.

**Erwartete Prüfzeilen** in `ct-wrap-demo-browser.facts.txt`.

```text
ok  outside the tunnel the application answers nothing (HTTP 503 on /api/whoami)
ok  the unchanged application works in the browser through the tunnel: cookie login, API call, server-sent events
event: ct-agent event: pq_e2e_established … hop_key_exchange=X25519MLKEM768 … path=web side=expose suite=ct-e2e/1
ok  the browser session is suite ct-e2e/1 (path web), hop key exchange X25519MLKEM768
ok  after `expose revoke` the page gets no further event (2.5 s; …)
ok  after a reload the revoked browser reaches the application no more (…)
ok  one video was recorded
```

**Thomas.**
„Es geht auch ohne Installation. Der Anbieter startet `expose` mit `--web`. Alice
bekommt einen Link. Sie öffnet ihn im Browser. Der Browser führt denselben
Handshake aus wie der Agent. Dann erscheint die Webanwendung. Unverändert, mit
Login und laufenden Daten. Jetzt widerruft der Anbieter. Der Zähler bleibt stehen.
Neu laden hilft nicht. Der Zugang ist weg. Eine Grenze nennen wir offen: Den
ersten Seitenaufruf schützt das Zertifikat der Webseite, und das ist klassisch.
Für hohen Schutzbedarf ist der Agent der richtige Weg.“

Auf dem Testbed hat der Eingang ein selbst signiertes Zertifikat, und Chromium ist
angewiesen, es anzunehmen. Auf einem echten Host ist es das Zertifikat der Domain
des Anbieters. Die Grenzen des Browserwegs stehen als N6 und N14 in
[ADR-0028](../adr/0028-ct-wrap-pq-commitment.md).

## Abspann

**Thomas.**
„Das war ct-wrap. Ein Befehl beim Anbieter. Ein Befehl bei der Nutzerin. Die
Altanwendung bleibt, wie sie ist. Der Kanal dazwischen ist hybrid: klassisch und
quantenfest. Und der Zugang lässt sich in Sekunden entziehen.“

## Was das Video nicht behauptet

- Es zeigt ein Testbed auf einem Host, kein Produktivsystem.
- Die Strecke vom Agenten zum Dienst bleibt im alten Protokoll (N7). Deshalb läuft
  der Agent auf dem Host des Dienstes.
- Schutz gegen einen Betreiber, der aktiv eingreift, gibt es nur, wenn der Code auf
  einem Weg übergeben wird, den dieser Betreiber nicht kontrolliert (Z2 in
  [ADR-0028](../adr/0028-ct-wrap-pq-commitment.md)).
- Alle Nicht-Zusagen N1 bis N17 stehen in ADR-0028 und im
  [Threat-Model](../security/threat-model.md).
