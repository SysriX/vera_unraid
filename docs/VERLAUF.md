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

## Die Seite

- **Zeitraum** 24 Stunden · 7 Tage · 30 Tage · 90 Tage; Kennzahlen: gerade verbunden, Geräte im Zeitraum, Sitzungen, ↓ / ↑.
- **Liniendiagramm:** Daten je Abschnitt (↓ grün, ↑ blau; je 5 Minuten / Stunde / Tag je nach Zeitraum) und – gestrichelt, rechte Achse – wie viele Geräte gleichzeitig verbunden waren. Maus darüber: Werte des Abschnitts.
- **Zeitstrahl „Wer war wann verbunden“:** eine Zeile je Gerät, ein Balken je Sitzung (grün = läuft gerade). **Maus über einen Balken → Infokarte:** Gerät, Besitzer, Rechner und angemeldeter Benutzer (bei VERA-Connect), Firewall, von – bis, Dauer, ↓ / ↑, von Adresse.
- **Geräte** und **Sitzungen** als Tabellen.
- **Klick** auf einen Balken, einen Namen oder eine Zeile öffnet den **Verlauf des Geräts:** alle Sitzungen seit Beginn der Aufzeichnung, Summen (Sitzungen, zusammen verbunden, ↓ / ↑, erste/letzte Sitzung), Daten je Tag (90 Tage) und ein Raster „Wann verbunden“ der letzten 14 Tage (Tag × Uhrzeit), ebenfalls mit Infokarte.

## API

`GET /api/history/overview?hours=24` · `GET /api/history/device?fw=<Firewall>&peer=<Zugang>&days=90` (Leserechte) · `PUT /api/history/settings?days=180` (Admin).
