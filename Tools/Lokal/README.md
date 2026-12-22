# Lokal-Update-Tool – einen Windows-PC aktuell, sicher und gepflegt halten

**Lokal-Update-Tool** ist eine kostenlose PowerShell-Sammlung mit grafischer Oberfläche für **einen einzelnen Windows-Computer ohne Domäne** (Einzelplatz, Homeoffice, kleines Büro ohne Server). Es installiert Windows-Updates, Treiber und Programm-Updates (winget), repariert ein hängendes Windows Update, aktualisiert auf Wunsch automatisch nach Zeitplan und prüft den Computer auf Sicherheit und Betrieb – jeweils mit Ampel, Empfehlung und Link zur Herstelleranleitung.

Grundsätze: Jede Änderung zeigt vorher eine Vorschau, fragt nach (Standard: Nein) und legt eine Sicherung an. Das Tool startet **nie** von selbst neu, außer Sie stellen es ausdrücklich ein. Für jede Aufgabe gibt es eine CMD-Startdatei (Doppelklick, fragt nach Administratorrechten).

- **Download:** unter [Releases](https://github.com/HMS260165/lokal-update-tool/releases) das ZIP laden, entpacken (z. B. nach `C:\LokalUpdate`), `Lokal-Update-Tool.cmd` doppelklicken. Einmal `Verknuepfungen-Anlegen.cmd` ausführen: dann gibt es das Tool mit Symbol auf dem Desktop und alle Aufgaben im Startmenü bzw. in der Windows-Suche.
- **Konfiguration:** beim ersten Start wird aus `DomainUpdate\Config\DomainUpdate.config.default.psd1` die eigene `DomainUpdate.config.psd1` erzeugt. Sie wird bei Updates nie überschrieben.
- **Daten:** Berichte unter `C:\LokalUpdate\Reports`, Arbeitsordner `C:\ProgramData\LokalUpdate`, geplante Aufgaben unter `\LokalUpdate\`. Ein parallel installiertes WinDomain Toolkit wird nicht berührt.
- **Getestet** für Windows 11 mit Windows PowerShell 5.1. Benutzung auf eigene Verantwortung.

Das Lokal-Update-Tool ist die Einzelplatz-Ausgabe des [WinDomain Toolkit](https://github.com/HMS260165/windomain-toolkit) und wird aus dessen Quellcode erzeugt (Fehlerbehebungen gelten für beide). Das Modul heißt deshalb technisch weiterhin `DomainUpdate`.

## Autor und Lizenz

**Sachverständigenbüro Schulte** – Webseite: [itschulte.de](https://itschulte.de) – Kontakt: [info@itschulte.de](mailto:info@itschulte.de) – GitHub: [HMS260165](https://github.com/HMS260165)

Lizenz: [MIT](LICENSE). Fehler und Wünsche gern als [Issue](https://github.com/HMS260165/lokal-update-tool/issues).

## Was es kann

| Bereich | Inhalt |
|---|---|
| Updates | Windows Update (Sicherheit, Qualität, optional **Treiber**), Programme per winget, Ablauf ① Scannen → ② Auswahl installieren → ③ Status prüfen, offene Updates nach Dringlichkeit (CISA KEV, EPSS), Update-Verlauf, Updates sperren/deinstallieren |
| Freigaben | Funktionsupdates (z. B. Windows 11 26H2) und neue Hauptversionen von Programmen erst nach Freigabe |
| **Reparatur von Windows Update** | Diagnose (Dienste, ausstehender Neustart, Speicherplatz, Update-Cache, Komponentenspeicher, Zeit, alte WSUS-Einträge einer früheren Domäne, Fehler im Verlauf) und Reparatur in Stufen: Dienste, Update-Cache leeren, DISM, SFC, winget zurücksetzen, WSUS-Reste entfernen (mit Sicherung) |
| **Automatisches Update** | Zeitplan (täglich oder an Wochentagen, Uhrzeit), installieren oder nur prüfen, **optional mit Treibern**, winget an/aus, Neustart aus / nur wenn nötig / immer, PC aus dem Energiesparmodus wecken, Lauf wird nachgeholt, wenn der PC zum Termin aus war |
| Neustart | jetzt, geplant oder wiederkehrend – wartet immer, bis laufende Installationen fertig sind |
| Software | installieren, deinstallieren, Inventar; Treiber und BIOS (Dell Command Update) |
| Loganalyse | Ereignisprotokolle nach Regeln auswerten (Datenträger, Abstürze, Bluescreens, Dienste, Updates, Fehlanmeldungen, Defender, PowerShell) mit Ampel, häufigste Fehler, Protokollgröße; Ereignisse suchen |
| **Angriffsprüfung** | Anmeldungen und Fehlversuche aus dem Internet (z. B. offener Remotedesktop), neue Konten, Administratoren, Dienste, Aufgaben und Programme, von außen erreichbare Dienste. Läuft bei jeder Loganalyse mit, nur lesen. „Nichts gefunden“ gilt nur, soweit das Protokoll zurückreicht |
| Gerät prüfen | Sicherheit, Betrieb und Härtung mit Ampel und Herstellerlink (Defender, Firewall, BitLocker, Secure Boot, TPM, Kontosperre, SMBv1, Speicherplatz, Ereignisse …) |
| Sicherheitsvorlagen | Defender, Microsoft 365 Apps, Edge, Chrome nach Hersteller-Baseline (Basis / Empfohlen / Streng) direkt lokal setzen, rückgängig machbar. Eigene Werte werden gespeichert, bleiben änderbar und lassen sich jederzeit erneut setzen |
| Kennwortrichtlinie | lokale Kennwort- und Sperrrichtlinie nach Microsoft-Empfehlung, BSI-Orientierung oder eigenen Werten (werden gemerkt und beim nächsten Mal vorbelegt) |
| Lokale Benutzer | Konten und Administratoren mit Ampel, neues Konto (Standard oder Admin, Startkennwort einmalig angezeigt), deaktivieren/aktivieren, Adminrechte, neues Kennwort. Inaktive Konten werden nur vorgeschlagen; das letzte aktive Administrator-Konto bleibt immer erhalten |
| Drucker | Drucker, Anschlüsse (WSD-Hinweis), Treiberalter, hängende Aufträge, Warteschlange leeren, unbenutzte Treiber entfernen |
| **Netzwerkplan** | Netz dieses Computers scannen (Ping, Namen, MAC-Hersteller, offene Standard-Ports, SNMP nur lesend) und grafisch anzeigen: Internet › Router › Netz › Geräte nach Art (PCs, Drucker, NAS, Switches/Router, WLAN, Sonstige). Neue und unbekannte Geräte werden markiert, Erreichbarkeit live prüfbar, Klick öffnet die Weboberfläche bzw. die Systemdetails dieses PCs, Export als HTML/PDF. Ändert nichts, meldet sich an keinem Gerät an |
| Überwachung | Datensicherung (Dateiversionsverlauf, Windows-Sicherung, OneDrive-Ordnersicherung, Veeam Agent, Schattenkopien), ablaufende Zertifikate, Sicherheitsampel, Systemdetails als Bericht |

## Inhalt

```
LokalUpdate\
├─ Lokal-Update-Tool.cmd             Doppelklick: Oberfläche (der normale Einstieg)
├─ Tool-Aktualisieren.cmd            neue Version aus GitHub suchen, nach Genehmigung installieren, rückgängig
├─ README.md, LICENSE
├─ Verknuepfungen-Anlegen.cmd       Verknüpfungen mit Symbol im Startmenü (alle Startdateien, auch für die Windows-Suche) und auf dem Desktop
├─ Updates\
│  ├─ Updates-Pruefen.cmd            nur prüfen, was fehlt (optional mit Treibern)
│  ├─ Updates-Installieren.cmd       installieren (fragt nach Treibern, winget und Neustart, Standard: aus)
│  ├─ Update-Reparatur.cmd           Windows Update prüfen und reparieren (Vorschau, Rückfrage)
│  ├─ Automatik-Einrichten.cmd       automatisches Update nach Zeitplan einrichten, jetzt ausführen, entfernen
│  ├─ Update-Verlauf.cmd             Update-Verlauf anzeigen
│  └─ Freigaben.cmd                  Funktionsupdates und neue Hauptversionen freigeben
├─ Pruefung\
│  ├─ Geraete-Pruefung.cmd           diesen Computer prüfen (Ampel, Empfehlung, Link), Bericht HTML/PDF/CSV
│  ├─ Datensicherung-Zertifikate.cmd Datensicherung und ablaufende Zertifikate
│  ├─ Loganalyse.cmd                 Ereignisprotokolle auswerten (Regeln mit Ampel), Ereignisse suchen
│  ├─ Angriffspruefung.cmd           Zugriffe aus dem Internet, neue Konten und Dienste, offene Ports
│  └─ System-Details.cmd             Systemdetails als HTML-Bericht
├─ Sicherheit\
│  ├─ Sicherheitsvorlagen.cmd        Defender/Office/Edge/Chrome prüfen und setzen
│  ├─ Kennwortrichtlinie.cmd         lokale Kennwortrichtlinie prüfen und setzen
│  └─ Lokale-Benutzer.cmd            lokale Konten anzeigen, anlegen, deaktivieren
├─ Netzwerk\Netzwerkplan.cmd         Netzwerk scannen, Geräteliste und Netzwerkplan (HTML/PDF)
├─ Drucker\Drucker.cmd               Drucker prüfen, Warteschlange leeren
├─ Software\                         Software installieren / deinstallieren
├─ Neustart\                         Neustart jetzt / planen / anzeigen
├─ Tools\Build-SBOM.ps1              SBOM (CycloneDX) zum Release erzeugen
└─ DomainUpdate\                     PowerShell-Modul (technischer Name)
```

## Befehle (PowerShell als Administrator)

```powershell
Import-Module C:\LokalUpdate\DomainUpdate\DomainUpdate.psd1
Get-DUWindowsUpdateHealth                                   # Windows Update prüfen
Repair-DUWindowsUpdate -WhatIf                              # Reparatur: Vorschau
Repair-DUWindowsUpdate -Full                                # komplett (Dienste, Cache, DISM, SFC, winget)
Register-DULocalUpdateSchedule -Days Wednesday -Time 12:00 -IncludeDrivers   # automatisch, mit Treibern
Get-DULocalUpdateSchedule
C:\LokalUpdate\Start-DomainUpdate.ps1 -Local -IncludeDrivers -RebootMode None
Test-DULocalBaseline -Level Empfohlen
Test-DULocalPasswordPolicy -Profile Microsoft
Get-DULocalAccount
Get-DUDeviceHealth
Get-DULogAnalysis -Days 7                                   # Ereignisprotokolle auswerten
Get-DUIntrusionCheck -Days 30                               # Zugriffe aus dem Internet prüfen
Search-DUEventLog -Level Kritisch, Fehler -Hours 24         # Ereignisse suchen
Get-DUDomainDoc                                             # Netzwerk scannen (Netze dieses Computers; -Subnet 192.168.1.0/24)
Export-DUNetworkMap -Format Html,Pdf -Open                  # Netzwerkplan speichern und öffnen
```

## Updates

Ab 1.4.0 aktualisiert sich das Tool selbst aus [Releases](https://github.com/HMS260165/lokal-update-tool/releases): Die Oberfläche sieht beim Start höchstens einmal täglich nach, zeigt eine neue Version mit Release-Notes an und installiert sie **erst nach Genehmigung** (*Genehmigen und installieren*, *Später* oder *Diese Version überspringen*). Von Hand: *Hilfe → Nach neuer Version suchen (GitHub)* oder `Tool-Aktualisieren.cmd` im Hauptordner.

Geprüft werden Prüfsumme (`.sha512` des Releases), Modul und Ausgabe. Ausgetauscht werden nur Programmdateien; die eigene Konfiguration (`DomainUpdate.config.psd1`), Freigaben, gespeicherte Werte und Berichte bleiben unverändert. Vorher wird gesichert, *Hilfe → Letzte Aktualisierung rückgängig machen* stellt die vorige Version wieder her. Abschalten: in der Konfiguration `SelfUpdate = @{ Mode = 'Off' }`.

Ältere Versionen (bis 1.3.x) einmalig von Hand aktualisieren: ZIP laden und über den vorhandenen Ordner entpacken.
