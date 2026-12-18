# Verlauf – wer war wann im VPN

Seite **Verlauf** in VERA (und im MIRA-Plugin): für **jedes** WireGuard-Gerät der OPNsense – Handy, Laptop, Rechner mit VERA-Connect, Standortverbindung –, wann es verbunden war, wie lange und wie viele Daten geflossen sind.

## Woher die Daten kommen

VERA fragt **jede Minute** jede eingeschaltete OPNsense ab (`wg show` über die API, dieselbe Abfrage wie die Live-Werte auf der WireGuard-Seite):

| Begriff | Bedeutung |
| --- | --- |
| **verbunden** | letzter Handshake jünger als 3 Minuten – WireGuard erneuert ihn alle 2 Minuten, solange Verkehr läuft (oder `PersistentKeepalive` gesetzt ist) |
| **Sitzung** | vom ersten „verbunden“ bis zum letzten Handshake; endet, wenn 3 Minuten kein neuer kommt |
| **Daten** | Zuwachs der Zähler des Zugangs zwischen zwei Abfragen (setzt die OPNsense die Zähler zurück, zählt ab 0 weiter). ↓ = von Gerät empfangen, ↑ = zum Gerät gesendet – aus Sicht der Firewall |
| **von Adresse** | öffentliche Adresse, von der das Gerät kam (Endpunkt laut OPNsense) |

Zusätzlich speichert VERA den Datenverkehr in 5-Minuten-Abschnitten für die Diagramme. Gelöscht wird nach der **Aufbewahrung** (Standard 180 Tage, oben auf der Seite einstellbar, Admin). Einstellungen über Umgebungsvariablen: `VERA_HISTORY_EVERY` (Sekunden zwischen den Abfragen, Standard 60), `VERA_HISTORY=0` schaltet den Verlauf ab.

Hinweis: Ein Gerät ohne Verkehr und ohne `PersistentKeepalive` macht keinen Handshake – es gilt dann als nicht verbunden, auch wenn der Tunnel auf dem Gerät „an“ ist.

## Warum kam kein Handshake mehr?

Zu jeder beendeten Sitzung speichert VERA den **Grund** (Infokarte, Sitzungsliste) und zeigt für jedes Gerät den **Zustand jetzt** (Geräteliste, Geräteseite):

| Grund | Woran VERA es erkennt | Bedeutung |
| --- | --- | --- |
| **am Rechner getrennt** | Bericht von VERA-Connect | Tunnel am Rechner von Hand getrennt |
| **im Heimnetz pausiert** | Bericht von VERA-Connect | Rechner ist im Heimnetz, VERA-Connect hat den Tunnel pausiert |
| **Tunnel an, kein Verkehr** | Bericht von VERA-Connect | Tunnel ist an, ohne Keepalive gibt es ohne Daten keinen Handshake – keine Störung |
| **Handshake scheitert** | Bericht von VERA-Connect | Tunnel ist an, erreicht die Firewall aber nicht (Internet, Port, Endpunkt, Schlüssel) |
| **Rechner meldet sich nicht** | VERA-Connect hat sich über 15 Minuten nicht gemeldet | Rechner aus, Standby oder ohne Internet |
| **Gerät meldet sich nicht mehr** | Zugang hat Keepalive, trotzdem kein Handshake | Tunnel am Gerät getrennt, Gerät aus oder ohne Netz |
| **kein Verkehr mehr (ohne Keepalive)** | kein Keepalive, die letzten Daten liegen länger zurück | Tunnel kann am Gerät noch an sein, es lief nur nichts |
| **Abbruch während Datenverkehr** | bis zuletzt flossen Daten | Verbindung brach ab (Netz weg, Gerät aus, getrennt) |

Bei Rechnern mit VERA-Connect ist der Grund erst **vorläufig**, bis deren nächster Bericht nach dem Ende eintrifft (VERA-Connect meldet sich bei einem Zustandswechsel sofort, sonst alle 5 Minuten); danach steht er fest. Für Handys & Co. kann VERA nur aus Keepalive und Datenfluss schließen – wer es eindeutig sehen will, stellt in deren Konfiguration `PersistentKeepalive = 25` ein: dann heißt „kein Handshake“ immer „Gerät nicht da“.

## Die Seite

- **Zeitraum** 24 Stunden · 7 Tage · 30 Tage · 90 Tage; Kennzahlen: gerade verbunden, Geräte im Zeitraum, Sitzungen, ↓ / ↑.
- **Liniendiagramm:** Daten je Abschnitt (↓ grün, ↑ blau; je 5 Minuten / Stunde / Tag je nach Zeitraum) und – gestrichelt, rechte Achse – wie viele Geräte gleichzeitig verbunden waren. Maus darüber: Werte des Abschnitts.
- **Zeitstrahl „Wer war wann verbunden“:** eine Zeile je Gerät, ein Balken je Sitzung (grün = läuft gerade). **Maus über einen Balken → Infokarte:** Gerät, Besitzer, Rechner und angemeldeter Benutzer (bei VERA-Connect), Firewall, von – bis, Dauer, ↓ / ↑, von Adresse.
- **Geräte** und **Sitzungen** als Tabellen.
- **Klick** auf einen Balken, einen Namen oder eine Zeile öffnet den **Verlauf des Geräts:** alle Sitzungen seit Beginn der Aufzeichnung, Summen (Sitzungen, zusammen verbunden, ↓ / ↑, erste/letzte Sitzung), Daten je Tag (90 Tage) und ein Raster „Wann verbunden“ der letzten 14 Tage (Tag × Uhrzeit), ebenfalls mit Infokarte.

## API

`GET /api/history/overview?hours=24` · `GET /api/history/device?fw=<Firewall>&peer=<Zugang>&days=90` (Leserechte) · `PUT /api/history/settings?days=180` (Admin).
