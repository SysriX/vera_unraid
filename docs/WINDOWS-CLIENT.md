# VERA-Connect – Windows-Client

Ein Windows-Programm, das sich seine WireGuard-Konfiguration selbst von VERA holt, WireGuard installiert und aktuell hält, den Tunnel überwacht und sich selbst über [UMA](https://github.com/SysriX/uma_unraid) aktualisiert. Rechner einmal installieren und in VERA freigeben – danach kümmert sich niemand mehr darum, auch nicht nach einem Konfigurationsverlust, neuen Schlüsseln oder einem WireGuard-Update.

> **Stand 1.7.2:** Das Fenster sagt beim „Letzten Handshake“, warum er ausbleibt (kein Keepalive → nur bei Datenverkehr, Gegenstelle antwortet nicht, im Heimnetz pausiert, gerade kein Verkehr); auch der VERA-Tunnel gilt ohne Keepalive als „an, kein Datenverkehr“ statt als gestört. Ändert sich sein Zustand, meldet VERA-Connect das sofort an VERA (für den Verlauf).
> **Stand 1.7.1:** Hat der Rechner mehr als einen Tunnel (eigene, VERA, vorhandene), setzt VERA-Connect `HKLM\SOFTWARE\WireGuard` › `MultipleSimultaneousTunnels` = 1 – sonst lässt WireGuard für Windows nur einen Tunnel gleichzeitig zu.
> **Stand 1.7.0 (mit VERA 1.5.0):** Vorhandene WireGuard-Tunnel des Rechners werden erkannt und lassen sich übernehmen (alle oder ausgewählte, gleich nach der Installation); je Tunnel „automatisch“ (verbindet außerhalb seines Heimnetzes, pausiert darin); Heimnetz-Erkennung für jeden Tunnel (VERA, eigene Prüfadresse oder DNS des Tunnels + gemerkter Router); Tunnel-Profile je Rechner in VERA, eigene zurückholbar, die anderer Rechner nur mit dem Passwort eines VERA-Administrators.
> **Stand 1.6.0:** Neues Tray-Symbol mit zwei Statuspunkten (links VERA, rechts WireGuard), klareres Schild, Tooltip und Menükopf mit beiden Zuständen, Hinweise bei Wechseln (VERA weg/wieder da, Tunnel ohne Verbindung, Heimnetz). Im Heimnetz (Tunnel pausiert) fragt VERA-Connect stündlich nach Updates (eine Minute nach dem Ankommen sofort), unterwegs mit laufendem Tunnel weiter alle 6 Stunden.
> **Stand 1.5.1:** Auto-Update wie beim DORA-Agent: erste Prüfung bei UMA 2 Minuten nach dem Start, danach alle 6 Stunden; „Nach Updates suchen“ im Tray, im Fenster und als `vera-connect.exe update` (jeder Benutzer) prüft sofort. Status „Updates: aktuell / 1.5.2 verfügbar / installiert … / wartet auf Freigabe in UMA“ mit Zeitpunkt der letzten Prüfung im Fenster und unter „Status anzeigen“.
> **Stand 1.4.0 (mit VERA 1.4.0):** Geräte-Ausweis – VERA-Connect schickt bei Anmeldung, Abfrage und UMA-Prüfung zusätzlich den Hardware-Fingerabdruck (SMBIOS-UUID, Mainboard-, BIOS- und Platten-Seriennummer, Hash des TPM-EK, MachineGuid) und den Schlüsselspeicher (`dpapi`). Den von VERA signierten Ausweis legt es als `credential.json` im Datenordner ab. Kennt VERA den Schlüssel nicht (401), meldet sich VERA-Connect neu an; ein neuer Schlüssel wartet dann in VERA auf „Schlüssel übernehmen“.
>
> **Stand 1.3.3:** Selbst-Update startet den Austausch außerhalb des Job-Objekts (Nuitka-onefile): erst mit Job-Ausbruch, sonst über WMI, zuletzt als einmalige geplante Aufgabe (SYSTEM) – vorher konnte der Update-Prozess zusammen mit dem Dienst beendet werden. Schleifenschutz: bietet UMA dieselbe Datei unter höherer Versionsnummer an, wird nicht installiert (Meldung im Status).
> **Stand 1.3.2:** Selbst-Update über UMA repariert: bis 1.3.1 scheiterte der Start des Update-Prozesses im Dienst mit „WinError 6 – Das Handle ist ungültig“ (Update wurde geladen, aber nie installiert); jetzt wird er ohne Handle-Vererbung gestartet. Setup über eine laufende Installation ersetzt die EXE jetzt zuverlässig (Tray wird geschlossen, gesperrte EXE umbenannt). Bis 1.3.1 blieb beim erneuten Ausführen des Setups mit laufendem Tray still die alte EXE – Abhilfe dort: Tray schließen (Rechtsklick › „Tray-Symbol schließen“), dann Setup erneut starten.
> **Stand 1.3.1:** Version gut sichtbar: oberster (grauer) Eintrag im Tray-Menü „VERA-Connect 1.3.1“, im Tooltip, im Fensterkopf (mit WireGuard-Version) und unter „Status anzeigen“; weicht der Dienst ab (gerade aktualisiert), steht seine Version dahinter.
> **Stand 1.3.0 (mit VERA 1.3.1):** Heimnetz-Erkennung – ist der Rechner im Netz, das ein Tunnel erreicht (z. B. 192.168.99.0/24), und antwortet VERA dort direkt, pausiert der Tunnel; beim Verlassen verbindet er wieder.
> **Stand 1.2.0 (mit VERA 1.3.0):** Fenster mit Live-Anzeige je Tunnel (Handshake, Endpunkt, Übertragung mit Rate und Grafik), mehrere Tunnel (eigene neben dem von VERA: anlegen, umbenennen, löschen, einzeln verbinden/trennen, Standard-Tunnel), Import aus `.conf` und aus einem Bild mit QR-Code, verschlüsselte Sicherung in VERA mit Versionsliste und Wiederherstellen.
> **Stand 1.1.5:** Installer mit eingebauten Einstellungen (VERA › Rechner), Verbindung prüfen im Tray, IPv4 zuerst, Kette über Windows-Prüfung.
> **Stand 1.1.1:** unvollständige Zertifikatsketten werden ausgeglichen, Fehler im Tray mit Grund.
> **Stand 1.1.0:** WireGuard kommt aus UMA (Komponente), sonst vom Hersteller.
> **Stand 1.0.0:** Ablauf gegen VERA 1.2 und UMA 0.1 getestet (WireGuard simuliert). Die EXE wird bei GitHub auf einem frischen Windows gebaut und dort mit echtem WireGuard getestet (Workflow „VERA-Connect Windows“, Release `connect-windows`). Im echten Netz noch nicht im Einsatz.

Quelltext: [`connect/`](../connect) – Python, nur Standardbibliothek, mit Nuitka zu einer EXE übersetzt (kein Python auf den Rechnern nötig).

## Installation

Eine Datei: **`VERA-Connect-Setup.exe`** (aus dem Release `connect-windows`). Sie ist Setup, Dienst und Tray-Programm zugleich.

```
VERA-Connect-Setup.exe                                  Doppelklick: fragt nach Administratorrechten und den Adressen
VERA-Connect-Setup.exe /S URL=https://<VERA_EXTERN> UPDATEURL=https://<UPDATE_URL> [ENROLLKEY=vk_…] [UPDATEKEY=…] [TUNNEL=Name]
```

| Parameter | Bedeutung |
| --- | --- |
| `URL` | Adresse von VERA (von außen erreichbar, nur der Pfad `/client/` muss freigegeben sein). Ein angehängtes `/client` oder `/getconfig` wird ignoriert |
| `UPDATEURL` | Adresse von UMA (nur `/u/` muss erreichbar sein). Leer = keine Selbst-Updates |
| `ENROLLKEY` | Anmelde-Schlüssel aus VERA › Rechner (nur nötig, wenn dort einer erzeugt wurde) |
| `UPDATEKEY` | öffentlicher Signaturschlüssel von UMA (UMA › Programme). Ohne: wird beim ersten Kontakt gemerkt |
| `TUNNEL` | eigener Name des Tunnels in Windows (sonst der aus der Freigabe in VERA) |
| `ADOPT` | `all` = vorhandene WireGuard-Tunnel des Rechners gleich übernehmen (für die stille Installation); ohne: das Fenster fragt nach |
| `ADOPTAUTO` | `1` = übernommene Tunnel „automatisch“ (verbinden außerhalb des Heimnetzes) |
| `ADOPTSTORE` | `1` = übernommene Tunnel als Profil in VERA für diesen Rechner speichern |
| `/S` | still, ohne Fragen – für GPO, DORA, Intune |

Ohne Parameter fragt das Setup nach den Adressen; leer lassen geht auch, dann im Tray unter **Einstellungen** nachtragen.

Installiert wird nach `C:\Program Files\VERA-Connect\`, Daten in `C:\ProgramData\VERA-Connect\` (nur SYSTEM/Administratoren; die Benutzer dürfen nur Status und Protokoll lesen). Eintrag in „Apps & Features“ zum Entfernen (`vera-connect.exe uninstall [/S]`).

## Ablauf

1. Der Dienst **VeraConnect** (LocalSystem) erzeugt beim ersten Start die **Rechner-Kennung** (aus SMBIOS-UUID, MachineGuid und BIOS-Seriennummer) und einen eigenen **Geräteschlüssel** (Ed25519, per DPAPI geschützt).
2. Er meldet sich bei VERA (`/client/enroll`) mit Rechnername, Domäne, angemeldetem Benutzer und Windows-Version. **VERA › Rechner** zeigt ihn unter „Freizugebende Rechner“; der Client fragt jede Minute nach und wartet.
3. **Freigeben** in VERA: OPNsense und Instanz wählen → „Neuen Zugang für diesen Rechner anlegen“ (empfohlen, Schlüssel entstehen in VERA) oder einen vorhandenen Zugang mit gespeichertem privatem Schlüssel.
4. Der Client holt die Konfiguration, speichert sie verschlüsselt zwischen, installiert bei Bedarf **WireGuard** (offizielles MSI von download.wireguard.com, Signatur „WireGuard LLC“ geprüft), richtet den **Tunnel als Dienst** ein (`WireGuardTunnel$<Name>`, läuft schon vor der Anmeldung; eigene Tunnel siehe unten) und schaltet den **WireGuard-Manager/Tray** ab.
5. Ab dann alle 30 s der **Wächter**: Tunnel weg → aus dem Zwischenspeicher wiederherstellen; kein Handshake seit 3 Minuten (und Internet da) → neu verbinden, mit wachsenden Pausen.
6. Alle 5 Minuten Abgleich mit VERA: geänderter Zugang (neue Schlüssel, andere Netze, Standortverbindung) → neue Konfiguration wird eingespielt. Gesperrt → Tunnel wird entfernt.
7. Alle 6 Stunden fragt VERA-Connect bei UMA nach: neuere VERA-Connect-Version → laden, **Signatur und SHA-256 prüfen**, Dienst ersetzt sich selbst. Bietet UMA die Komponente **wireguard** an, kommt WireGuard (Erstinstallation und Updates) aus UMA – du bestimmst dort, wann eine neue WireGuard-Version verteilt wird. Ohne UMA bzw. ohne Komponente: täglich direkt vom Hersteller.

Ist VERA nicht erreichbar, bleibt die letzte Konfiguration aktiv.

## Tray (ersetzt den von WireGuard)

Das VERA-Schild mit **zwei Punkten**, die unten links und rechts hinter dem Schild hervorschauen:

| Punkt | grün | gelb | rot | grau | blau | kein Punkt |
| --- | --- | --- | --- | --- | --- | --- |
| **links – VERA** | erreichbar, freigegeben | wartet auf Freigabe · länger nicht erreicht · kein Zugang zugeordnet | nicht erreichbar · Fehler · abgelehnt · gesperrt | keine Adresse eingetragen | – | – |
| **rechts – WireGuard** | Tunnel verbunden | verbindet · WireGuard wird eingerichtet | keine Verbindung | im Heimnetz pausiert | von Hand getrennt | noch kein Tunnel |

Alles grau = der Dienst läuft nicht. Der Tooltip zeigt Version, „VERA: …“ und „WireGuard: …“ (mit Tunnelnamen), ebenso die zwei grauen Zeilen oben im Menü. Bei Wechseln erscheint ein Hinweis (VERA nicht/wieder erreichbar, Tunnel verbunden/ohne Verbindung, im Heimnetz/Heimnetz verlassen). Das Symbol wird in der Größe der Bildschirmskalierung geladen (scharf bei 125/150/200 %).

Menü: oben grau die **laufende Version** („VERA-Connect 1.3.1“) und der Zustand · **VERA-Connect öffnen** (auch per Doppelklick) · **Tunnel ›** jeder Tunnel einzeln an/aus (Haken = verbunden, ★ = Standard) · **Verbinden** (Standard-Tunnel) / **Alle trennen** · Konfiguration neu holen · Status · Verbindung prüfen · Protokoll · Einstellungen (Administrator). Den Tunnel von VERA trennen geht nur, wenn VERA es erlaubt (Schalter unter Rechner). Von Hand getrennt bleibt ein Tunnel bis „Verbinden“ oder bis zum nächsten Neustart von Windows.

## Fenster: Tunnel live, verwalten, importieren, sichern

`vera-connect.exe gui` – aus dem Tray oder per Doppelklick auf das Symbol.

| Bereich | Inhalt |
| --- | --- |
| **Tunnelliste** | alle Tunnel mit Herkunft (VERA / eigener) und Zustand, ★ = Standard-Tunnel. Doppelklick = verbinden/trennen |
| **Live-Anzeige** | Zustand, Endpunkt, letzter Handshake, Empfangen/Gesendet gesamt und aktuelle Rate, Adresse, DNS, erlaubte Netze, öffentlicher Schlüssel; Grafik der letzten 3 Minuten (Empfang grün, Senden blau), jede Sekunde aktualisiert |
| **Neu …** | Editor mit frischem Schlüsselpaar und Vorlage; der öffentliche Schlüssel wird angezeigt (bei der Gegenstelle eintragen). Die Konfiguration wird beim Tippen geprüft |
| **Aus Datei (.conf) …** | WireGuard-Konfiguration übernehmen (Name aus dem Dateinamen, änderbar) |
| **Aus QR-Bild …** | Bilddatei wählen oder den Pfad eintippen (PNG, JPEG, BMP, GIF, TIFF) – z. B. der QR-Code aus VERA, einer FRITZ!Box, OPNsense oder ein Bildschirmfoto. Der Code wird auf dem Rechner gelesen (eigener Leser, nichts geht ins Internet), danach wie beim Datei-Import prüfen und speichern |
| **Heimnetz …** | Heimnetz-Erkennung je Tunnel: an/aus, eigene Heimnetze, eigene Prüfadresse (siehe unten) |
| **Bearbeiten / Umbenennen / Löschen / Als Standard** | eigene Tunnel frei; der Tunnel von VERA lässt sich nur umbenennen und als Standard setzen (Inhalt kommt aus VERA, Löschen über Sperren in VERA) |
| **Sicherung in VERA** | „Jetzt sichern …“ (Kommentar + Kennwort) und „Versionen / wiederherstellen …“ (Liste mit Zeitpunkt, Rechner, Tunneln, Version, Kommentar; Wiederherstellen mit Kennwort, wahlweise auch die Adressen von VERA/UMA; Löschen) |

Lesen darf jeder Benutzer; **Verbinden/Trennen** auch (über `ui\`). Alles andere – anlegen, importieren, ändern, löschen, Standard, Sicherung – braucht **Administratorrechte**: Das Fenster fragt dann per UAC nach (oder oben „Als Administrator öffnen“, dann nur einmal).

### Mehrere Tunnel – Regeln

- **Standard-Tunnel:** wird nach einem Neustart von Windows verbunden, alle anderen eigenen Tunnel sind dann aus. Der Tunnel von VERA ist anfangs Standard; ist ein eigener Tunnel Standard, bleibt der VERA-Tunnel nach dem Neustart getrennt – außer VERA verbietet das Trennen, dann ist er immer an.
- **Ganzer Verkehr:** Nur ein Tunnel darf `0.0.0.0/0` bzw. `::/0` umleiten. Wird ein zweiter solcher Tunnel verbunden, trennt VERA-Connect den ersten (den VERA-Tunnel nicht, wenn VERA das Trennen verbietet – dann wird das Verbinden abgelehnt).
- **Wächter:** jeder verbundene Tunnel wird überwacht und bei Bedarf wiederhergestellt. Neu verbunden wird bei fehlendem Handshake nur, wenn der Tunnel `PersistentKeepalive` hat (sonst gibt es ohne Verkehr gar keinen Handshake – Anzeige „aktiv“).
- **Getrennte Tunnel** sind in Windows nicht als Dienst eingerichtet (starten also auch nicht von selbst); ihre Konfiguration liegt verschlüsselt (DPAPI) in `state.json`.
- **VERA sieht** im Bericht des Rechners Name, Herkunft und Zustand aller Tunnel (keine Schlüssel) – VERA › Rechner › Details.
- **Entfernen** von VERA-Connect entfernt alle Tunnel-Dienste; die eigenen Tunnel bleiben (getrennt) für eine Neuinstallation gespeichert.

### Heimnetz-Erkennung (Tunnel im eigenen Netz pausieren)

Ist der Rechner im Netz, das ein Tunnel ohnehin erreicht, braucht er den Tunnel nicht – VERA-Connect pausiert ihn dann von selbst:

1. Alle paar Sekunden liest der Dienst die IPv4-Adressen der **aktiven** Netzwerkadapter (WireGuard/Wintun-Adapter, Loopback und 169.254.x.x zählen nicht).
2. Liegt eine davon in einem **Heimnetz** des Tunnels, wird geprüft. Heimnetze sind die `AllowedIPs` des Tunnels (ohne `0.0.0.0/0`) oder – unter „Heimnetz …“ – eigene Netze. Beispiel: Adapter hat `192.168.99.57`, Tunnel erreicht `192.168.99.0/24`.
3. **Prüfung** – je Tunnel, in dieser Reihenfolge:
   - eigene **Prüfadresse** `host:port` (falls eingetragen) antwortet direkt über den Adapter;
   - sonst **VERA** (falls VERA in diesen Netzen liegt) antwortet direkt mit seiner Kennung – siehe unten;
   - sonst der **gemerkte Router** (MAC-Adresse des Standard-Gateways): stimmt er, ist es das Heimnetz; ein anderer Router mit gleichen Adressen (Hotel) zählt nicht;
   - noch nichts gemerkt: ein **DNS-Server des Tunnels** in diesen Netzen (z. B. `DNS = 192.168.99.1`) antwortet direkt über den Adapter (TCP 53) – dann wird der Router gemerkt und entscheidet ab da allein.

   Zur VERA-Prüfung: VERA muss in einem der Heimnetze liegen (Name löst intern dorthin auf) und **direkt über diesen Adapter** antworten – die Anfrage geht mit der Adapter-Adresse als Absender raus, nicht durch den Tunnel – und zwar mit der Kennung (`instance`) des VERA, das der Client aus dem normalen Betrieb kennt. Ein Hotel- oder Kundennetz mit zufällig gleichem Adressbereich zählt deshalb nicht. Statt VERA kann je Tunnel eine eigene Prüfadresse `host:port` eingetragen werden (dann reicht eine TCP-Verbindung; die Adresse muss im Heimnetz liegen).
4. Bestanden → Tunnel **pausiert** (Windows-Dienst entfernt, Zustand „im Heimnetz – pausiert“, im Protokoll und in VERA sichtbar). Das Netz wird verlassen (Adresse weg/anders) → innerhalb von Sekunden **wieder verbunden**. Positive Prüfungen gelten 10 Minuten, negative 2 Minuten, jede Netzänderung prüft sofort neu.

Hinweise:
- Standardmäßig **an** für jeden Tunnel; abschaltbar je Tunnel (Fenster › „Heimnetz …“ bzw. `vera-connect.exe tunnel home <Name> off`).
- Tunnel mit `0.0.0.0/0` haben keine eigenen Heimnetze – dann gilt das /24-Netz ihres privaten DNS-Servers (z. B. `DNS = 192.168.99.1` → `192.168.99.0/24`); sonst das Netz eintragen: `vera-connect.exe tunnel home <Name> on --networks 192.168.99.0/24`.
- Den gemerkten Router zeigt das Fenster beim Tunnel; „Heimnetz / Automatik …“ › „Gemerkten Router vergessen“ lernt ihn neu (z. B. nach Routertausch).
- **Automatisch** (je Tunnel, „Heimnetz / Automatik …“ bzw. `vera-connect.exe tunnel auto <Name> on`): der Tunnel verbindet sich von selbst – auch nach dem Start von Windows – und pausiert nur in seinem Heimnetz. So können alle Tunnel „an“ sein, und VERA-Connect pausiert genau den, in dessen Netz der Rechner gerade ist. Von Hand getrennt bleibt er bis zum nächsten Neustart getrennt. Von mehreren automatischen Tunneln mit `0.0.0.0/0` läuft nach dem Start nur einer (der Standard-Tunnel zuerst).
- Liegt VERA in einem anderen internen Netz als der Rechner (z. B. Server-VLAN), muss dieses Netz zu den Heimnetzen gehören – oder eine Prüfadresse im Netz des Rechners nehmen (z. B. die Firewall `192.168.99.1:443`).
- Die Einstellungen gehören zur Sicherung in VERA.

### Vorhandene WireGuard-Tunnel übernehmen

War auf dem Rechner schon WireGuard für Windows mit eigenen Tunneln eingerichtet, findet VERA-Connect sie (Ordner `C:\Program Files\WireGuard\Data\Configurations` – die dort verschlüsselten `.conf.dpapi` liest der Dienst als SYSTEM – und Tunnel-Dienste `WireGuardTunnel$…`, die auf eine andere Datei zeigen):

- **Nach der Installation** öffnet das Setup das Fenster und bietet die gefundenen Tunnel an: Haken je Tunnel (übernehmen), je Tunnel **automatisch**, und „in VERA für diesen Rechner speichern“. Später: gelbe Leiste oben im Fenster, Knopf „Vorhandene Tunnel …“ oder Tray › „Vorhandene Tunnel übernehmen …“.
- Übernommene Tunnel verwaltet ab dann VERA-Connect (Live-Anzeige, Wächter, Heimnetz, Automatik, Sicherung). Ein laufender Tunnel bleibt verbunden – sein Dienst wird nur auf die Datei von VERA-Connect umgestellt. Die Originaldatei von WireGuard bleibt unverändert liegen.
- „Nicht mehr fragen“ merkt sich die nicht übernommenen Tunnel; neue werden wieder angeboten.
- Still (GPO/DORA): `ADOPT=all [ADOPTAUTO=1] [ADOPTSTORE=1]`; per Befehl: `vera-connect.exe tunnel found` / `tunnel adopt <Name>|all [--auto] [--store]`.

### Tunnel-Profile in VERA (je Rechner)

- Tunnel mit „**In VERA für diesen Rechner speichern**“ (beim Übernehmen oder unter „Heimnetz / Automatik …“) legt VERA-Connect als **Profil** in VERA ab – verschlüsselt mit dem Schlüssel von VERA (wie die privaten Schlüssel der eigenen Zugänge). Jede Änderung (umbenennen, bearbeiten, löschen, Automatik, Heimnetz) wird abgeglichen.
- **Zurückholen** (z. B. nach Neuinstallation von Windows): Fenster › „Aus VERA übernehmen …“ › „Eigene Profile“.
- **Profil eines anderen Rechners** übernehmen (z. B. neuer Laptop eines Mitarbeiters): dort Benutzer und Passwort eines **VERA-Administrators** eingeben › „Profile anderer Rechner laden“ › auswählen › „Übernehmen“. VERA prüft das Passwort selbst (nur Rolle Administrator), sperrt nach 5 Fehlversuchen 15 Minuten und schreibt Übernahme und Fehlversuche ins Protokoll und in den Verlauf beider Rechner.
- In VERA: Rechner › Details › „Tunnel-Profile in VERA“ (Liste, Löschen).
- Unterschied zur **Sicherung**: die Sicherung ist mit einem eigenen Kennwort verschlüsselt, das VERA nicht kennt (nur der Rechner/Benutzer kann sie öffnen); Profile kann VERA selbst entschlüsseln – dafür lassen sie sich mit einem Admin-Passwort auf andere Rechner übertragen.

### Sicherung in VERA

- Inhalt: alle eigenen Tunnel (mit privaten Schlüsseln), Standard-Tunnel, Name des VERA-Tunnels, Adressen von VERA/UMA. Der Tunnel von VERA selbst nicht – den liefert VERA ohnehin neu.
- **Verschlüsselt auf dem Rechner** mit einem Kennwort (PBKDF2-HMAC-SHA256 mit 600 000 Runden, Inhalt mit HMAC-SHA256 im Zählermodus verschlüsselt und mit HMAC-SHA256 geschützt – nur Standardbibliothek). VERA speichert nur den verschlüsselten Block und lesbare Eckdaten (Tunnelnamen, Version, Kommentar) und kennt das Kennwort nie. **Kennwort weg = Sicherung unbrauchbar.**
- Nur **freigegebene** Rechner können sichern, und jeder sieht nur seine eigenen Sicherungen (signierte Anfragen wie bei der Konfiguration, Pfade `/client/backup/…`).
- VERA behält je Rechner die letzten **20** Sicherungen (einstellbar unter Rechner: „Sicherungen je Rechner behalten“).
- **Neuer Rechner / neue Hardware:** In VERA › Rechner › Details des alten Rechners bei der Sicherung **„Übertragen …“** wählen – der neue Rechner bekommt eine Kopie und kann sie mit dem Kennwort wiederherstellen. Gleiche Hardware nach Neuinstallation von Windows erkennt VERA am Rechner-Kennzeichen wieder (nach erneuter Freigabe).
- Wiederherstellen **ersetzt** alle eigenen Tunnel durch die aus der Sicherung (inkl. verbunden/getrennt).

### Befehlszeile (Administrator, z. B. für Skripte oder DORA)

```
vera-connect.exe tunnel list
vera-connect.exe tunnel import C:\pfad\buero.conf [Name] [--connect]
vera-connect.exe tunnel import-qr C:\pfad\qr.png [Name] [--connect]
vera-connect.exe tunnel connect|disconnect|default|delete <Name>
vera-connect.exe tunnel rename <Name> <NeuerName>
vera-connect.exe tunnel home <Name> on|off [--networks 192.168.99.0/24,…] [--check host:port]
vera-connect.exe tunnel auto <Name> on|off
vera-connect.exe tunnel found
vera-connect.exe tunnel adopt <Name>|all [--auto] [--store]
set VC_BACKUP_PASSPHRASE=…   (sonst wird nach dem Kennwort gefragt)
vera-connect.exe backup create [--comment "…"]
vera-connect.exe backup list
vera-connect.exe backup restore <ID> [--settings]
vera-connect.exe backup delete <ID>
vera-connect.exe qr-decode C:\pfad\bild.png        (jeder Benutzer: zeigt nur den Text des QR-Codes)
```

In PowerShell-Skripten mit `| Out-String` aufrufen (z. B. `& vera-connect.exe backup list | Out-String`) – sonst wartet PowerShell nicht auf das Ende und `$LASTEXITCODE` stimmt nicht. In `cmd` und mit `Start-Process -Wait` wird ohnehin gewartet.

Die Befehle gehen als Datei in `C:\ProgramData\VERA-Connect\cmd\` an den Dienst (nur SYSTEM und Administratoren dürfen dort schreiben und lesen; die Datei wird sofort nach dem Lesen gelöscht).

## Sicherheit

| Baustein | Inhalt |
| --- | --- |
| **Signierte Anfragen** | jede Anfrage an VERA und UMA mit dem Geräteschlüssel signiert (Zeit ±5 min, Einmal-Nonce); VERA merkt sich den Schlüssel bei der Anmeldung |
| **Freigabe von Hand** | ohne Freigabe in VERA keine Konfiguration |
| **Geklonte Rechner** | andere Hardware-Kennung oder anderer Schlüssel → neuer Eintrag bzw. wieder „wartet auf Freigabe“ |
| **Anmelde-Schlüssel** | optional: nur Rechner mit diesem Schlüssel erscheinen überhaupt in der Liste |
| **Konfiguration auf dem Rechner** | Tunnel-Datei nur für SYSTEM/Administratoren lesbar, Zwischenspeicher zusätzlich DPAPI-verschlüsselt |
| **Updates** | WireGuard nur mit gültiger Signatur von WireGuard LLC; VERA-Connect nur mit gültiger UMA-Signatur |
| **Kein Domänen-Admin** | der Dienst läuft als SYSTEM und braucht keine gespeicherten Zugangsdaten |
| **Verwalten nur als Administrator** | Befehle an den Dienst nur über `cmd\` (SYSTEM/Administratoren); Benutzer dürfen nur lesen und verbinden/trennen |
| **Sicherungen** | auf dem Rechner mit Kennwort verschlüsselt; VERA kennt das Kennwort nicht, nur freigegebene Rechner, nur eigene Sicherungen |
| **Tunnel-Profile** | in VERA verschlüsselt; ein Rechner bekommt seine eigenen, fremde nur mit dem Passwort eines VERA-Administrators (Sperre nach 5 Fehlversuchen, Protokoll) |
| **Heimnetz** | pausiert nur bei Nachweis: Prüfadresse, VERA mit Kennung, gemerkter Router oder (erstmals) DNS des Tunnels – gleiche Adressen allein reichen nicht |

## WireGuard über UMA verteilen

1. UMA › Externe Quellen › **+ Quelle**: `https://download.wireguard.com/windows-client/` – UMA erkennt WireGuard, die Architekturen und schlägt „Komponente wireguard für VERA-Connect“ vor.
2. Neue WireGuard-Versionen holt UMA dann selbst, prüft die Signatur von WireGuard LLC und bietet sie VERA-Connect an (sofort oder als Entwurf).
3. Die Rechner brauchen dafür keinen Zugriff auf wireguard.com – nur auf UMA (`/u/`).

## VERA-Connect selbst aktualisieren (UMA)

**Automatisch:** Der Dienst fragt 2 Minuten nach jedem Start und danach alle 6 Stunden bei UMA nach (bei einem Fehler nach 1 Stunde erneut). **Im Heimnetz** (mindestens ein Tunnel wegen Heimnetz pausiert, keiner läuft) fragt er **stündlich** und eine Minute nach dem Ankommen sofort – dort ist UMA direkt erreichbar, Updates kommen also schnell an. Unterwegs mit laufendem Tunnel bleibt es bei 6 Stunden. **Sofort:** Tray › „Nach Updates suchen“, im Fenster der gleichnamige Knopf oder `vera-connect.exe update`. Das Ergebnis steht im Fenster oben („Updates: …, geprüft vor …“) und unter „Status anzeigen“.

1. In UMA das Programm **`vera-connect`** anlegen (Wer bekommt Updates? → nur freigegebene Rechner oder alle).
2. Neue `VERA-Connect-Setup.exe` als neue Version hochladen und veröffentlichen.
3. Die Rechner fragen alle 6 Stunden nach; bei „nur freigegebene Rechner“ erscheinen sie in UMA › Rechner zur Freigabe.
4. Läuft beim Update ein Tray oder Fenster (EXE gesperrt), wird die laufende EXE umbenannt (`vera-connect.exe.old-…`, beim nächsten Dienststart gelöscht) und die neue daneben gelegt. Ab 1.2.0 startet sich der Tray nach einem Update selbst neu; beim Sprung von 1.1.x auf 1.2.0 läuft der alte Tray bis zur nächsten Anmeldung weiter – das Fenster „VERA-Connect öffnen“ gibt es erst danach.
5. **VERA-Connect 1.2 braucht für Sicherungen VERA 1.3** (sonst Meldung „VERA kennt keine Sicherungen“); alles andere läuft auch mit VERA 1.2.

## Fehlersuche

Im Tray: **„Verbindung prüfen“** testet Schritt für Schritt Namensauflösung, Port, Zertifikat (OpenSSL und Windows) und die Antwort von VERA und UMA. Der Bericht – mit den letzten Protokollzeilen – landet als Textdatei auf dem Desktop und in der Zwischenablage. Ohne Tray: `vera-connect.exe diagnose --out bericht.txt`.

| Meldung im Tray (Status) bzw. in `C:\ProgramData\VERA-Connect\connect.log` | Ursache · Lösung |
| --- | --- |
| **Zertifikat von VERA nicht prüfbar (unable to get local issuer certificate)** | Der Server/Reverse-Proxy schickt nur sein eigenes Zertifikat ohne Zwischenzertifikat. Browser gleichen das aus, Programme nicht. VERA-Connect ≥ 1.1.1 lädt die fehlenden Zwischenzertifikate dann selbst nach (die Prüfung bleibt streng – nur gegen bereits vertrauenswürdige Wurzeln). **Richtig beheben:** am Reverse-Proxy die vollständige Kette (*fullchain*) hinterlegen. Prüfen: `openssl s_client -connect <VERA_EXTERN>:443 -servername <VERA_EXTERN> -showcerts` muss mehr als ein Zertifikat zeigen |
| Name von VERA nicht auflösbar (DNS) | DNS-Eintrag fehlt oder der Rechner nutzt einen anderen DNS |
| Zeitüberschreitung | Port 443 von außen gesperrt bzw. Weiterleitung fehlt |
| VERA antwortet nicht wie erwartet | vor `/client/` hängt eine Anmeldeseite (z. B. Authentik) – `/client/` im Proxy ohne Anmeldung durchlassen (die Anfragen sind signiert) |
| wartet auf Freigabe in VERA | Rechner in VERA › Rechner freigeben |
