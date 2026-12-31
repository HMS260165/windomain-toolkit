﻿# WinDomain Toolkit – Windows-Domäne aktualisieren, dokumentieren und prüfen

**WinDomain Toolkit** ist eine kostenlose PowerShell-Sammlung mit grafischer Oberfläche für kleine und mittlere Windows-Domänen (Active Directory). Es verteilt von **einem zentralen Server** aus (Push) oder **standalone direkt auf einem einzelnen Client/Server** Windows-Updates und Third-Party-Software (winget, optional Chocolatey), priorisiert Updates nach Schwachstellen (CVE, CISA KEV, EPSS) und hilft bei der täglichen Verwaltung: Inventar und Netzwerkdokumentation, Netzwerkplan, Gruppenrichtlinien, Kennwortrichtlinie, Laufwerke, Benutzer und Gruppen, Drucker, AD- und Geräte-Hygiene, Windows LAPS, Sicherheitsvorlagen, Zertifikate, Datensicherung und ein monatlicher Sicherheitsbericht.

Grundsätze: Jede Änderung zeigt vorher eine Vorschau, fragt nach (Standard: Nein) und legt eine Sicherung an. Alles ist optional. Für jede Aufgabe gibt es eine CMD-Startdatei (Doppelklick, fragt nach Administratorrechten).

- **Download:** unter [Releases](https://github.com/HMS260165/windomain-toolkit/releases) das ZIP laden oder das Repository klonen, entpacken (z. B. nach `C:\DomainUpdate`), `Start-GUI.cmd` doppelklicken. Einmal `Verknuepfungen-Anlegen.cmd` ausführen: dann gibt es das Toolkit mit Symbol auf dem Desktop und alle Aufgaben im Startmenü bzw. in der Windows-Suche.
- **Konfiguration:** beim ersten Start wird aus `DomainUpdate\Config\DomainUpdate.config.default.psd1` die eigene `DomainUpdate.config.psd1` erzeugt. Alle Namen, Domänen und IP-Adressen in dieser Anleitung (z. B. `contoso.local`, `SERVER01`, `PC01`, `192.168.1.x`) sind Beispiele.
- **Technischer Name:** Modul, Ordner, Funktionen (`*-DU*`), geplante Aufgaben und GPOs heißen aus Kompatibilitätsgründen weiterhin `DomainUpdate`. Bestehende Installationen laufen nach einem Update unverändert weiter.
- **Getestet** für Windows 11 und Windows Server 2025 mit Windows PowerShell 5.1. Benutzung auf eigene Verantwortung – bitte zuerst in einer Testumgebung ausprobieren.
- **Broschüre:** [Produktbroschüre als PDF](docs/WinDomain-Toolkit-Broschuere.pdf) (4 Seiten A4, zum Ausdrucken oder Weitergeben)

## Autor und Lizenz

**Sachverständigenbüro Schulte** – Webseite: [itschulte.de](https://itschulte.de) – Kontakt: [info@itschulte.de](mailto:info@itschulte.de) – GitHub: [HMS260165](https://github.com/HMS260165)

Lizenz: [MIT](LICENSE). Fehler und Wünsche gern als [Issue](https://github.com/HMS260165/windomain-toolkit/issues).

## Technische Beschreibung

PowerShell-Modul, das Windows-Updates und Third-Party-Software auf die Clients einer AD-Domäne verteilt. Ergebnis: Log, CSV-Dateien und ein HTML-Report pro Lauf, dazu ein Software-Inventar je Client (Grundlage für die Priorisierung nach CVE/KEV/EPSS).

## Inhalt

```
DomainUpdate\
├─ Start-GUI.cmd                     Doppelklick: GUI (Push auf Domänen-Clients) – der normale Einstieg
├─ Start-GUI-Lokal.cmd               Doppelklick: GUI nur für diesen Computer
├─ Tool-Aktualisieren.cmd            neue Version aus GitHub suchen, nach Genehmigung installieren, rückgängig (ab v5.6)
├─ README.md
├─ Verknuepfungen-Anlegen.cmd       Verknüpfungen mit Symbol im Startmenü (alle Startdateien, auch für die Windows-Suche) und auf dem Desktop
├─ Updates\
│  ├─ Scan-Lokal.cmd / Update-Lokal.cmd  diesen Computer prüfen / aktualisieren (ohne GUI, fragt nach Neustart, Standard: aus)
│  ├─ Installation-Pruefen.cmd       Prüfen, ob auf Rechnern gerade installiert wird
│  ├─ Update-Verlauf.cmd             Update-Verlauf eines Rechners anzeigen
│  ├─ Freigaben.cmd                 Funktionsupdates (z. B. Windows 11 26H2) und neue Hauptversionen genehmigen
│  ├─ Update-Cache-Leeren.cmd        Reparatur: Windows-Update-Cache leeren
│  ├─ Ring-Ausfuehren.cmd            Update-Ring (Pilot/Breite/Server) jetzt ausführen
│  └─ Cache-Einrichten.cmd           Zentralen Download-Cache auf dem Server einrichten
├─ Neustart\
│  ├─ Neustart-Jetzt.cmd             Computer jetzt neu starten oder herunterfahren (mit Rückfrage aller Einstellungen)
│  ├─ Neustart-Planen.cmd            Neustart/Herunterfahren planen: einmalig, täglich, wöchentlich (mit Rückfrage)
│  ├─ Neustart-Anzeigen.cmd          Geplante Neustarts anzeigen / abbrechen
│  ├─ Aufwecken.cmd                  Computer per Wake-on-LAN wecken
│  └─ MAC-Tabelle.cmd                MAC-Tabelle anzeigen, CSV-Export/-Import, DHCP einlesen
├─ Software\
│  ├─ Software-Installieren.cmd      Software (winget) gezielt auf Computern installieren
│  └─ Software-Deinstallieren.cmd    Software remote deinstallieren
├─ Dokumentation\
│  ├─ Netzwerk-Domaene-Doku.cmd      Netzwerk & Domäne (AD, Gateways, Netze, DHCP, DNS, CA, Scan) als HTML/PDF/CSV
│  ├─ System-Details.cmd             Systemdetails (Hardware, OS, Platten, USB, Software) als HTML-Bericht
│  ├─ System-Export.cmd              Systemdetails exportieren (HTML, PDF, CSV): einer, mehrere oder alle
│  ├─ Sicherheitsampel.cmd           Sicherheitsampel, Lizenzen/Garantie und Ereignisprotokoll je Rechner (HTML/PDF/CSV)
│  ├─ Netzwerk-Aenderungen.cmd       Änderungen im Netz anzeigen, Geräte freigeben, MAC-Herstellerliste laden
│  ├─ Doku-Zeitplan.cmd              Dokumentation monatlich erstellen und per Mail senden (einrichten, testen, entfernen)
│  └─ Compliance-Dashboard.cmd       Compliance-Ampel als HTML öffnen
├─ Benutzer\
│  ├─ Benutzer-Loeschen.cmd          Benutzer löschen (Prüfung, Sicherung, AD-Papierkorb, Basisordner)
│  ├─ Inaktive-Konten.cmd           Inaktive Konten: Vorschlagsliste, deaktivieren nur namentlich mit Rückfrage
│  ├─ Benutzer-Anlegen.cmd           Benutzer anlegen, auch als Kopie einer Vorlage, mit persönlichem Laufwerk
│  ├─ Gruppen.cmd                    Gruppen anzeigen/anlegen/kopieren, Mitglieder pflegen, Gruppen übertragen
│  └─ Persoenliche-Laufwerke.cmd     Freigabe Home$ / Umleitung$ einrichten, Basisordner anlegen, Ordnerumleitung
├─ Geraete-Hygiene\  Geraete-Pruefung.cmd, Geraete-Korrektur.cmd, Temp-Leeren.cmd, LAPS-Einrichten.cmd, Netzwerkgeraete-Pruefung.cmd, Treiber-BIOS.cmd
├─ Ueberwachung\    Ueberwachung.cmd (offene Updates nach KEV/EPSS, Zertifikate, Datensicherung), Loganalyse.cmd, Angriffspruefung.cmd, DHCP-DNS-Konto.cmd, Freigaben-Pruefung.cmd, Sicherheitsbericht.cmd, Host-Sicherung.cmd (auf dem Hyper-V-Host starten), AD-Sicherung.cmd (regelmäßige AD-Kopie), AD-Wiederherstellung.cmd (einzelne Dinge daraus zurückholen)
├─ AD-Hygiene\
│  ├─ AD-Pruefung.cmd                AD-Prüfung mit Ampel + Bericht (ändert nichts)
│  ├─ AD-Korrektur.cmd               Korrektur zu einem Prüfpunkt (Vorschau, Rückfrage, Sicherung)
│  └─ AD-Skript.cmd                  fertiges PowerShell-Skript zu einem Prüfpunkt speichern und öffnen
├─ Drucker\
│  ├─ Drucker.cmd                    Drucker anzeigen/anlegen/entfernen, Treiber installieren, GPO-Zuweisung, Bericht
│  ├─ Drucker-Hygiene.cmd            Druckerhygiene prüfen, letzte Prüfung, Bericht (ändert nichts)
│  └─ Drucker-Korrektur.cmd          Korrektur zu einem Prüfpunkt (Vorschau, Rückfrage, Sicherung)
├─ Richtlinien\
│  ├─ GPO-Verwaltung.cmd             Gruppenrichtlinien anzeigen, Bericht, bearbeiten, anlegen, verknüpfen, sichern, wiederherstellen
│  ├─ Kennwortrichtlinie.cmd         Kennwort-/Sperrrichtlinie prüfen (Microsoft/BSI/eigene Werte) und setzen, PSO für Admins
│  ├─ Sicherheitsvorlagen.cmd        Defender, Microsoft 365 Apps, Edge, Chrome per GPO: prüfen, setzen, ADMX
│  └─ Laufwerke.cmd                  Laufwerkszuordnungen: Bestand, ändern, anlegen, entfernen, Vorschläge, Bericht
├─ Einrichtung\
│  ├─ Client-Pruefung.cmd            Clients prüfen und reparieren, Worker neu installieren oder per GPO verteilen
│  ├─ WinRM-GPO-Erstellen.cmd        GPO anlegen, die WinRM auf den Clients einschaltet
│  ├─ WinRM-Aktivieren.cmd           WinRM sofort auf DIESEM Rechner einschalten (fragt nach Server-IP)
│  ├─ WinRM-Diagnose.cmd             WinRM auf DIESEM Rechner prüfen
│  ├─ RSAT-Installieren.cmd          RSAT-Verwaltungstools (DHCP, AD, GPO, DNS) installieren
│  ├─ gMSA-Einrichten.cmd            Dienstkonto für automatische Läufe einrichten
│  ├─ Skripte-Signieren.cmd          Skripte signieren (AllSigned)
│  └─ Fremdrechner-Zulassen.cmd      AUF DEM SERVER: Rechner außerhalb der Domäne / per IP zulassen (TrustedHosts + Zugangsdaten)
├─ Show-DomainUpdateGui.ps1          Grafische Oberfläche (WPF)
├─ Start-DomainUpdate.ps1            Startskript (manuell oder als geplanter Task)
├─ Tools\                            Hilfsskripte für WinRM; Rechner-Einrichten.cmd + .ps1 = Notfall-Einrichtung AM RECHNER (auf USB-Stick kopieren); SBOM-Erstellen.cmd = Software-Stückliste (CycloneDX)
└─ DomainUpdate\
   ├─ DomainUpdate.psd1 / .psm1      Modul (läuft auf dem Update-Server)
   ├─ Private\Worker.ps1             Wird auf jeden Client kopiert und dort als SYSTEM ausgeführt
   ├─ Private\DomainDoc.ps1          Netzwerk- und Domänen-Dokumentation (Scan, SNMP, MAC-Hersteller)
   ├─ Private\NetworkMap.ps1         Netzwerkplan (grafisch): Topologie, SVG für HTML/PDF, Ping-Status
   ├─ Private\HygieneScripts.ps1     fertige Skripte (Schattenkopien, Sicherung, LAPS, …)
   ├─ Private\Hygiene.ps1            AD-Hygiene: Prüfung mit Ampel, Korrekturen, Bericht
   ├─ Private\Printers.ps1           Druckserver, Drucker, Treiber, Zuweisung per GPO, Druckerbericht
   ├─ Private\Users.ps1              Benutzer, Gruppen, persönliche Laufwerke, Ordnerumleitung
   ├─ Private\Policy.ps1             Gruppenrichtlinien, Kennwortrichtlinie, Laufwerkszuordnungen und Vorschläge
   ├─ Private\Extras.ps1             Sicherheitsampel, Lizenzen/Garantie, Änderungserkennung, zeitgesteuerte Doku
   ├─ Private\Install-DUClient.ps1   Installiert den Worker dauerhaft auf einem Client (WinRM oder GPO)
   ├─ Private\PowerGuard.ps1        Schutz: Neustart/Herunterfahren wartet, bis laufende Installationen durch sind
   └─ Config\DomainUpdate.config.psd1  Alle Einstellungen (wird beim ersten Start aus DomainUpdate.config.default.psd1 angelegt)
```

**Update einer bestehenden Installation (ab v3.5.1):** ZIP einfach über den vorhandenen Ordner entpacken. Die Konfiguration ist nicht mehr im ZIP (nur noch die Vorlage `DomainUpdate.config.default.psd1`), eine vorhandene `DomainUpdate.config.psd1` wird also nie überschrieben. Beim ersten Start (GUI, CMD oder geplanter Task) läuft einmal je Version automatisch die Migration (`Invoke-DUMigration`):

- Sicherung von `Config\*.psd1/*.json` nach `Config\Backup\<Zeit>_vor_<Version>\`
- Konfiguration nur anlegen, wenn sie fehlt; neue Einstellungen gelten mit ihrem Standardwert aus der Vorlage, vorhandene Werte bleiben unverändert
- alte Startdateien aus dem Hauptordner (vor v3.5.1) werden in die Sicherung verschoben (Verknüpfungen darauf neu anlegen)
- geplante Tasks unter `\DomainUpdate\` werden auf fehlende Pfade geprüft
- Daten bleiben, wo sie sind: Reports, Cache (MAC-Tabelle, Systemdetails, Domänen-Doku), Sperrliste, Verlauf, Worker auf den Clients
- Protokoll: `Config\Backup\migration.log`, `Config\migration.json` und Protokollfenster der GUI (`[MIGR ]`)

Hinweis: Wer in der eigenen Konfiguration `Reboot.Mode = 'IfRequired'` stehen hat, behält das für Ringe und Kommandozeile; in der GUI steht der Neustart trotzdem immer zuerst auf **None**.

## So funktioniert es

1. Zielrechner aus dem AD lesen (OU, nur Arbeitsstationen, aktive Konten, letzte Anmeldung ≤ 30 Tage).
2. Parallel per TCP prüfen, ob WinRM (Port 5985) erreichbar ist.
3. Per `Invoke-Command` (parallel, Standard 25 gleichzeitig) auf jeden Client: Worker-Skript nach `C:\ProgramData\DomainUpdate` kopieren und als **einmaligen geplanten Task unter SYSTEM** starten. Das ist nötig, weil die Windows-Update-API in einer WinRM-Sitzung Download und Installation verweigert. Der Task wird danach wieder entfernt.
4. Der Worker erledigt lokal:
   - **Windows Update** über die Windows-Update-API. Ist WSUS per GPO gesetzt, wird WSUS genutzt (Freigaben bleiben also gültig). Alternativ `MicrosoftUpdate` (inkl. Office/anderer MS-Produkte) oder `WindowsUpdate` direkt. Filter nach Kategorie, KB und Titel (Preview- und Funktionsupdates sind standardmäßig ausgeschlossen). Pro Update werden Schweregrad und **CVE-IDs** mitgeschrieben.
   - **winget**: alle verfügbaren Upgrades aus der Quelle `winget` (mit Whitelist/Blacklist), dazu Push-Installation von Paketen aus `InstallIds`, die auf jedem Client vorhanden sein sollen.
   - **Chocolatey** (optional), falls auf Clients vorhanden.
   - **Software-Inventar** aus der Registry (Name, Version, Hersteller).
5. Zentral: Neustart steuern (`None` / `IfRequired` / `Force`, mit Vorwarnung für angemeldete Benutzer per `shutdown /r /t`), Reports schreiben, optional per Mail versenden.

## Voraussetzungen

| Wo | Was |
|---|---|
| Update-Server | Windows PowerShell 5.1 oder PowerShell 7, RSAT-AD-PowerShell (`Install-WindowsFeature RSAT-AD-PowerShell`), Konto mit lokalen Adminrechten auf den Clients (z. B. eigene Gruppe „Client-Admins“ per GPO in lokale Administratoren) |
| Clients | Windows 11 (Windows 10 geht auch), WinRM aktiviert (bei Windows 11 standardmäßig aus, daher per GPO, siehe unten), Firewall TCP 5985 vom Update-Server erlaubt |
| Clients (winget) | App Installer / winget vorhanden (bei Windows 11 und aktuellen Windows 10 Standard). Fehlt winget, wird das im Report vermerkt, Windows-Updates laufen trotzdem |

**WinRM per GPO aktivieren** (Computerkonfiguration):
- *Richtlinien › Administrative Vorlagen › Windows-Komponenten › Windows-Remoteverwaltung › WinRM-Dienst › „Remoteserververwaltung über WinRM zulassen“* → aktiviert, IPv4-Filter z. B. IP des Update-Servers
- *Einstellungen › Systemsteuerung › Dienste › WinRM* → Start: Automatisch
- *Windows Defender Firewall › Eingehende Regeln* → vordefinierte Regel „Windows-Remoteverwaltung (HTTP eingehend)“, Remote-IP auf den Update-Server beschränken

## Schnellstart

1. Ordner `DomainUpdate` auf den Update-Server kopieren, z. B. nach `C:\Tools\DomainUpdate`. Falls die Dateien aus dem Internet kommen: `Get-ChildItem C:\Tools\DomainUpdate -Recurse | Unblock-File`.
2. `DomainUpdate\Config\DomainUpdate.config.psd1` anpassen, mindestens `Targets.SearchBase` und `Reporting.OutputPath`.
3. Erst nur prüfen, mit einer Pilot-OU:
   ```powershell
   cd C:\Tools\DomainUpdate
   .\Start-DomainUpdate.ps1 -SearchBase 'OU=Pilot,OU=Clients,DC=firma,DC=local' -ScanOnly
   ```
4. Report ansehen (`<OutputPath>\<Datum-Uhrzeit>\Report.html`), dann installieren:
   ```powershell
   .\Start-DomainUpdate.ps1 -SearchBase 'OU=Pilot,OU=Clients,DC=firma,DC=local'
   ```
5. Einzelne Rechner ohne Neustart:
   ```powershell
   .\Start-DomainUpdate.ps1 -ComputerName PC001,PC002 -RebootMode None
   ```

Direkt mit dem Modul:
```powershell
Import-Module C:\Tools\DomainUpdate\DomainUpdate\DomainUpdate.psd1
Get-DUTargetComputer -SearchBase 'OU=Clients,DC=firma,DC=local' | Format-Table
Invoke-DomainUpdate -SearchBase 'OU=Clients,DC=firma,DC=local' -SkipWindowsUpdate   # nur Third-Party
Invoke-DomainUpdate -WhatIf                                                          # entspricht -ScanOnly
```

## Standalone auf einem einzelnen Client oder Server

Am einfachsten per Doppelklick auf `Start-GUI-Lokal.cmd` (mit Oberfläche) oder `Updates\Scan-Lokal.cmd` / `Updates\Update-Lokal.cmd` (ohne). Alle CMD-Dateien fragen selbst nach Adminrechten und umgehen die Execution Policy nur für diesen Aufruf.

Ohne AD, ohne WinRM, ohne Update-Server: Ordner auf den Rechner kopieren und als Administrator starten.

```powershell
# mit Oberfläche (fragt per UAC nach Adminrechten)
powershell.exe -ExecutionPolicy Bypass -File C:\Tools\DomainUpdate\Show-DomainUpdateGui.ps1 -Local

# ohne Oberfläche
.\Start-DomainUpdate.ps1 -Local -ScanOnly     # nur prüfen
.\Start-DomainUpdate.ps1 -Local -RebootMode None
```

Intern läuft derselbe Worker als SYSTEM-Task, nur eben lokal. Reports landen wie gewohnt unter `Reporting.OutputPath`. Auch im Push-Modus wird der eigene Rechner automatisch lokal bearbeitet, wenn er in der Liste steht. Funktioniert auf Windows 11 und Windows Server 2025 (winget ist auf Server 2025 mit dabei; fehlt es, laufen die Windows-Updates trotzdem).

## Lokal-Update-Tool: Einzelplatz-Ausgabe ohne Domäne (ab v5.2)

Aus derselben Codebasis entsteht das **[Lokal-Update-Tool](https://github.com/HMS260165/lokal-update-tool)** für einen einzelnen Windows-PC ohne Domäne: nur die Menüs, die dort sinnvoll sind (Updates mit optionalen Treibern, Reparatur von Windows Update, automatisches Update nach Zeitplan, Geräteprüfung, Sicherheitsvorlagen und Kennwortrichtlinie lokal, lokale Benutzer und Drucker, Datensicherung, Zertifikate). AD, GPO, WinRM, Worker-Verteilung, Ringe, Cache und Netzwerkdoku fehlen dort.

- Gebaut wird es mit `Tools\Build-LokalUpdate.ps1 -OutDir <Ordner> -Version 1.0.0 -Commit <Commit>`. Das Skript kopiert Modul und Oberfläche, schreibt `DomainUpdate\Edition.psd1` (Edition = 'Lokal') und trennt alle Daten von einer parallel installierten Domänen-Version (`C:\ProgramData\LokalUpdate`, `C:\LokalUpdate\Reports`, Aufgaben `LokalUpdate-*` unter `\LokalUpdate\`). CMD-Startdateien und README kommen aus `Tools\Lokal\`.
- Fehlerbehebungen werden nur hier gemacht; das Lokal-Update-Tool hat eigene Versionsnummern (ab 1.0.0).
- Ohne `Edition.psd1` ändert sich am WinDomain Toolkit nichts. Die neuen Funktionen (`Repair-DUWindowsUpdate`, `Register-DULocalUpdateSchedule`, `Test-DULocalBaseline`, `Get-DULocalAccount` …) gibt es auch hier für den eigenen Computer.

## WinRM auf den Clients einschalten

Bei Windows 11 ist WinRM ab Werk **aus**. Dann meldet das Tool „Rechner antwortet, Port 5985 geschlossen“ oder „Zeitüberschreitung (Firewall …)“. **Erreichbarkeit prüfen** zeigt den Grund je Client in der Spalte *Ergebnis* und zählt die Gründe im Log zusammen.

Direkt in der GUI (Menü *Einrichtung › WinRM*):

| Button | Was passiert | Wann |
|---|---|---|
| **GPO für OU anlegen** | Legt die GPO „DomainUpdate - WinRM fuer Update-Server“ an (oder aktualisiert sie) und verknüpft sie mit der oben gewählten OU: Dienst WinRM automatisch, Listener an, Firewall TCP 5985 **nur von den eingetragenen Server-IPs** | Dauerhafte Lösung für alle Clients, **ohne jeden Client anzufassen**. Die GPO enthält zusätzlich eine einmalige „Sofortige Aufgabe“, die WinRM ohne Neustart einschaltet, sobald der Client die Richtlinie verarbeitet (automatisch alle 90–120 Minuten, sofort nach Neustart oder `gpupdate`). Braucht GPMC (`Install-WindowsFeature GPMC`) und Domänen-Admin. Kontrolle am Client: `gpresult /r /scope computer` |
| **Auf gewählten sofort aktivieren** | Startet die Aktivierung per WMI/DCOM auf den angehakten Clients und prüft danach Port 5985 | Sofort, ohne Neustart. Klappt nur, wenn WMI/DCOM (RPC) vom Server aus erreichbar ist |
| **Auf diesem Rechner** | Schaltet WinRM lokal ein | Standalone-Rechner oder Test |

Das Feld **Erlaubte Server-IP(s)** ist mit den IPs dieses Servers vorbelegt.

Per Skript: `Enable-DUWinRMGpo -TargetOU 'OU=Clients,…' -ManagementIP 192.168.1.10` und `Enable-DUWinRMRemote -ComputerName PC001,PC002`. Ohne GUI geht es mit `Einrichtung\WinRM-GPO-Erstellen.cmd`, und einzelne Clients schaltest du mit `Einrichtung\WinRM-Aktivieren.cmd` direkt am Gerät ein.

Wenn WinRM gar nicht gewünscht ist, nutze den Weg **ohne WinRM** (Worker über Freigabe und GPO, siehe „Worker verteilen“, Weg B).

## Server aktualisieren

Oben rechts neben der OU wählst du **Nur Arbeitsstationen**, **Nur Server** oder **Arbeitsstationen + Server** und klickst dann auf **Clients laden**. Die Spalte *Rolle* zeigt Client, Server oder **DC** (Domänencontroller).

- Server und DCs sind nach dem Laden **nicht vorausgewählt**. Hake sie bewusst einzeln an.
- Server werden **nie automatisch neu gestartet**, sondern nur als „Neustart nötig“ gemeldet. Wer das will, setzt das Häkchen **auch Server** neben „Neustart“ (bzw. `-RebootServers` / `Reboot.Servers = $true`).
- Vor der Installation zeigt die Rückfrage, welche Server betroffen sind.
- Windows Server 2025 hat WinRM ab Werk an, die GPO ist dafür nicht nötig. Fehlt winget auf einem Server, laufen die Windows-Updates trotzdem, und der Status bleibt „Erfolgreich“.
- Den Update-Server selbst bearbeitet das Tool lokal ohne WinRM (**Dieser Computer**).

Per Skript: `Invoke-DomainUpdate -ComputerName SRV01 -ScanOnly` oder `Get-DUTargetComputer -Type Servers`. Standard für die AD-Abfrage ist `Targets.Type` in der Konfiguration.

## Auswahl: was wird wo installiert?

1. Im Tab **1. Clients** die Rechner anhaken und **Scannen (was fehlt?)** klicken. Es wird nichts installiert.
2. Die GUI wechselt in den Tab **2. Ausstehende Updates – Auswahl**. Dort steht jede fehlende Windows-Update-KB und jedes winget-Paket je Computer, mit Version alt/neu, Schweregrad und CVEs.
3. Auswählen:
   - Häkchen in der Spalte **Inst.** je Zeile,
   - **Filter** (z. B. `KB5099999`, `Firefox` oder einen Computernamen) plus **Alle anhaken** / **Keine**, um ein Update auf allen Clients oder alles auf einem Client zu wählen,
   - **Nur Sicherheit / Kritisch**, **Markierte an/aus** für mehrere markierte Zeilen.
4. **Auswahl installieren**: Jeder Computer installiert genau die für ihn angehakten Einträge. Das Ergebnis erscheint je Zeile in der Spalte **Ergebnis**.

Per Skript geht das mit `Invoke-DomainUpdate -Selection @{ 'PC001' = @{ WindowsUpdate = @('<Update-Titel>'); Winget = @('7zip.7zip') } }`.

## Worker verteilen

Normalerweise kopiert jeder Push-Lauf den Worker kurz auf den Client. Zusätzlich kann der Worker **dauerhaft** auf den Clients installiert werden. Er läuft dann per geplantem Task selbstständig (Standard: mittwochs 12:00 plus bis zu 60 Minuten Zufallsverzögerung, einstellbar unter `Deployment.Schedule`), auch wenn der Server aus ist oder WinRM fehlt.

**Weg A – per WinRM aus der GUI oder dem Skript**
- GUI, Tab 1, Zeile **Worker**: **Verteilen / aktualisieren**, **Status abfragen**, **Entfernen**. Die Spalte *Worker* zeigt Version, nächsten Lauf und letztes Ergebnis.
- Skript: `Install-DUWorker -SearchBase 'OU=Clients,…'`, `Get-DUWorkerStatus …`, `Uninstall-DUWorker …`
- Ist der Worker schon aktuell (gleiche Version und Einstellungen), wird nichts verändert. `-Force` erzwingt die Neuinstallation.

**Weg B – ohne WinRM per Freigabe und GPO**
1. Freigabe anlegen, z. B. `\\SRV01\DomainUpdate$` mit den Unterordnern `Client` (Domänencomputer: Lesen) und `Results` (Domänencomputer: Ändern). In der Konfiguration `Deployment.PackageShare` und `Deployment.ResultShare` eintragen.
2. GUI **Paket auf Freigabe** oder `Publish-DUWorkerPackage` legt Worker, Einstellungen und `Install-DUClient.cmd` in `Client` ab.
3. GPO für die Client-OU: *Computerkonfiguration › Richtlinien › Windows-Einstellungen › Skripts › Starten* → `\\SRV01\DomainUpdate$\Client\Install-DUClient.cmd`. Alternativ eine GPO-Aufgabe (Einstellungen › Geplante Aufgaben, „Sofortige Aufgabe“, Konto SYSTEM).
4. Die Clients installieren beim Start den Worker, aktualisieren ihn, sobald eine neue Version auf der Freigabe liegt, und legen ihre Ergebnisse als `<Computer>.json` in `Results` ab.
5. GUI **Ergebnisse von Freigabe** oder `Import-DUResult` erstellt daraus den Report. Clients ohne Ergebnis in den letzten 14 Tagen erscheinen als *Stale/Veraltet*.

**Weg C – automatisch per Gruppenrichtlinie, repariert sich selbst (ab v5.0.4, empfohlen)**
Menü *Einrichtung › Worker › Automatisch per Gruppenrichtlinie verteilen* bzw. `Einrichtung\Client-Pruefung.cmd` (Option G) oder `Enable-DUWorkerGpo -TargetOU 'OU=Computer,DC=contoso,DC=local'`.
1. Das Client-Paket kommt auf `Deployment.PackageShare`. Ist dort nichts eingetragen, legt das Tool die Freigabe `DomainUpdate-Client$` (Ordner `C:\DomainUpdate-Client`, Domänencomputer: Lesen) an und trägt sie in die Konfiguration ein (nur diese eine Zeile, mit Sicherung).
2. GPO **DomainUpdate - Worker verteilen** mit zwei Aufgaben als SYSTEM: einmalig sofort beim nächsten Gruppenrichtlinien-Update und dauerhaft 5 Minuten nach jedem Start sowie täglich (zufällig verzögert). `Install-DUClient.ps1` ist dabei idempotent: Ist alles aktuell, passiert nichts. Fehlt der Worker, ist er veraltet oder beschädigt, fehlt der Task oder ist er deaktiviert, wird repariert.
3. Kein WinRM nötig. Nach einem Toolkit-Update reicht *Paket auf Freigabe legen*, dann holen sich die Clients die neue Version selbst.
4. Protokoll am Client: `C:\ProgramData\DomainUpdate-Setup\install.log`.

Neue Version ausrollen: Paket neu veröffentlichen (Weg B und C) oder **Verteilen / aktualisieren** klicken (Weg A).

## Grafische Oberfläche (ab v3.0)

Start per Doppelklick auf `Start-GUI.cmd` (Push) bzw. `Start-GUI-Lokal.cmd` (nur dieser Computer). Die blaue Leiste zeigt den Ablauf: **① Computer laden → ② Scannen → ③ Auswahl installieren → ④ Status prüfen**.

**Tabs**

| Tab | Inhalt |
|---|---|
| ① Computer | OU + Art (Arbeitsstationen / Server / beide) → **Laden**. Tabelle mit Status, Fortschritt, Aktivität, Neustart-Termin, Worker. Unten: Auswahl, Umfang (WU / winget), Neustart-Optionen und **Scannen** / **Alles installieren** / **Abbrechen** |
| ② Ausstehende Updates | Nach dem Scan: alles, was fehlt, mit **Priorität** (P1–P4), EPSS, KEV-Hinweis. Filtern, gruppieren, anhaken, **③ Auswahl installieren**. „Markierte sperren …“ sperrt Updates zentral |
| ④ Status je System / Software | Übersicht je Software/KB oder je Computer |
| Automatik | Update-Ringe, Zeitpläne, Test der Benachrichtigung |
| Compliance | Ampel je Computer (Tage seit vollständig aktuell, offene P1), Dashboard als HTML |
| Verlauf & Sperren | Update-Verlauf der angehakten Computer, markiertes KB deinstallieren oder sperren, Liste der zentral gesperrten Updates |

**Menü** (alles, was man seltener braucht): *Datei* (Konfiguration, Reports), *Computer* (hinzufügen, Erreichbarkeit, „Läuft gerade eine Installation?“), *Neustart* (planen / anzeigen / abbrechen), *Wartung* (Verlauf, Cache leeren, sperren, deinstallieren), *Verteilung* (Worker, Freigabe, WinRM), *Schwachstellen* (KEV aktualisieren, Erklärung P1–P4), *Sicherheit* (gMSA, Signierung, WinRM HTTPS).

**Rechtsklick** auf die Computerliste: die häufigsten Aktionen für die angehakten Computer. „Markierte Zeilen anhaken“ hakt genau die mit der Maus markierten Zeilen an.

Der Bereich zwischen Tabelle und Log lässt sich mit der Maus verschieben.

## Priorisierung nach Schwachstellen (optional)

Nach jedem Scan gleicht das Tool die CVEs der Windows-Updates mit dem **CISA-KEV-Katalog** (aktiv ausgenutzte Lücken) und **FIRST EPSS** (Wahrscheinlichkeit einer Ausnutzung in den nächsten 30 Tagen) ab:

| Priorität | Regel |
|---|---|
| **P1 Sofort** | schließt eine Lücke aus dem KEV-Katalog |
| **P2 Hoch** | EPSS ≥ 10 %, MSRC „Critical“ oder Third-Party-Produkt mit aktiv ausgenutzten Lücken in den letzten 12 Monaten (Namensabgleich, Heuristik) |
| **P3 Mittel** | MSRC „Important“ oder EPSS ≥ 1 % |
| **P4 Niedrig** | alles andere |

Im Tab ② filtern („P1 + P2“) oder mit **Nur P1 + P2** anhaken. Report und `Details.csv` enthalten Priorität, KEV, EPSS. Der Update-Server braucht dafür Internet zu `www.cisa.gov` und `api.first.org` (Proxy: `Vulnerability.Proxy`). Abschalten: `Vulnerability.Enabled = $false`.

## Update-Steuerung und Reparatur

| Funktion | GUI | PowerShell / CMD |
|---|---|---|
| Update/Paket zentral sperren (wird nirgends mehr installiert, auch nicht vom geplanten Worker nach erneutem Verteilen) | Tab ② „Markierte sperren“, Verlauf-Tab, Menü *Updates und Software* | `Block-DUUpdate -Id KB5034441 -Reason '…'`, `Unblock-DUUpdate`, `Get-DUBlockedUpdate`. Gespeichert in `Config\Blocked.json` |
| Windows-Funktionsupdates (z. B. Windows 11 26H2) und neue Hauptversionen von winget-Paketen genehmigen, zurückstellen oder sperren, auch nur für einen Ring oder einzelne PCs | Menü *Updates und Software › Freigaben* | `Set-DUApproval -Type FeatureUpdate -Version 26H2 -Status Genehmigt -Ring Pilot`, `Get-DUApproval`, `Get-DUApprovalRequest`, `Updates\Freigaben.cmd`. Gespeichert in `Config\Approvals.json` (siehe *Neu in v5.1.0*) |
| Update deinstallieren (wusa, ersatzweise DISM, ohne Neustart; optional gleich sperren) | Verlauf-Tab „Markiertes deinstallieren“, Menü *Updates und Software* | `Uninstall-DUUpdate -ComputerName PC1 -KB KB5048667 -AlsoBlock` |
| Update-Verlauf je Computer (Windows Update + von DomainUpdate installierte Pakete) | Verlauf-Tab | `Get-DUUpdateHistory -ComputerName PC1`, `Updates\Update-Verlauf.cmd` |
| Reparatur: Update-Cache leeren (Dienste stoppen, SoftwareDistribution + catroot2 umbenennen) | Menü *Updates und Software* | `Reset-DUUpdateCache -ComputerName PC1`, `Updates\Update-Cache-Leeren.cmd` |
| Windows Update dieses Computers prüfen und in Stufen reparieren: Dienste, Cache, DISM, SFC, winget, Reste alter WSUS-Einträge (mit Sicherung, ohne Neustart) (ab v5.2) | Menü *Updates und Software › Windows Update prüfen und reparieren* (im Lokal-Modus) | `Get-DUWindowsUpdateHealth`, `Repair-DUWindowsUpdate -WhatIf`, `Repair-DUWindowsUpdate -Full` |

Hinweis: Kumulative Windows-11-Updates (LCU) lassen sich oft nicht per wusa entfernen. Das Tool versucht dann DISM und meldet sonst, dass es nur über *Einstellungen › Update-Verlauf* geht.

## Zeitgesteuert (z. B. jeden Mittwoch 12:00)

Für einen **einzelnen Computer** (ab v5.2): `Register-DULocalUpdateSchedule -Days Wednesday -Time 12:00 -IncludeDrivers` richtet eine SYSTEM-Aufgabe ein (Treiber optional, Neustart Standard aus, Lauf wird nachgeholt). Für die Domäne:

```powershell
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Tools\DomainUpdate\Start-DomainUpdate.ps1'
$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Wednesday -At 12:00
Register-ScheduledTask -TaskName 'DomainUpdate' -Action $a -Trigger $t -User 'FIRMA\svc-domainupdate' -Password (Read-Host 'Passwort') -RunLevel Highest
```
Besser als ein Konto mit Passwort ist ein **gMSA**, das per GPO lokaler Admin auf den Clients ist.

## Zentraler Download-Cache (Standard, ohne WSUS)

**Ablauf:** Nach jedem Scan (und vor „Alles installieren“ bzw. Ringen per kurzem Vorab-Scan) lädt der Update-Server alles, was die Clients brauchen, **einmal** in den Cache:

- **Windows-Updates:** genau die Microsoft-Download-Adressen, die der Windows-Update-Dienst des Clients beim Scan nennt. Bei der Installation legt der Worker die Dateien aus der Freigabe in den Windows-Update-Cache des Clients (`CopyToCache`). Windows prüft Signatur und Hash wie bei einem normalen Download.
- **winget-Pakete:** `winget download` auf dem Server (prüft die SHA256-Prüfsumme). Der Client prüft die Prüfsumme noch einmal und installiert still (MSI, WiX, Burn, NSIS, Inno, EXE mit Schaltern aus dem Manifest).
- **Fallback:** Fehlt eine Datei, ist die Freigabe nicht erreichbar, passt die Prüfsumme nicht oder klappt die Installation aus dem Cache nicht, lädt der Client selbst aus dem Internet wie bisher. Report, `Details.csv` (Spalte `Source`) und Tab ② („· aus Cache“) zeigen, woher jedes Update kam.

**Einrichtung:** passiert beim ersten Scan automatisch (Ordner `C:\DomainUpdate\Cache\Content`, Freigabe `\\<Server>\DomainUpdateCache$`, Lesen für Domänencomputer, Schreiben nur für Admins). Von Hand: Menü *Cache › Server-Cache einrichten* bzw. `Updates\Cache-Einrichten.cmd` / `Initialize-DUCache`. Abschalten: Häkchen **über Server-Cache** im Tab ① bzw. `Cache.Enabled = $false`. Dateien, die 60 Tage nicht gebraucht wurden, löscht das Tool (`KeepDays`).

**Grenzen:** Manche Windows-11-Updates (vor allem kumulative Updates, die als Express-/UUP-Pakete kommen) nennen beim Scan keine vollständigen Download-Adressen. Diese laden die Clients weiter selbst. Microsoft-Store- und ZIP-/portable winget-Pakete ebenso. Der geplante Worker (ohne Push) nutzt den Cache nur für Dateien, die schon dort liegen.

**Alternativen, bewertet:**

| Weg | Bewertung |
|---|---|
| **Eigener Cache (umgesetzt)** | Keine Zusatzsoftware, deckt Windows Update **und** winget ab, eingebauter Fallback. Lücke: Express-/UUP-Inhalte |
| **Übermittlungsoptimierung (Peer-to-Peer im LAN)** | Per GPO *Download-Modus 1 (LAN)*: Clients teilen bereits geladene Updates untereinander, auch Express-/UUP-Inhalte. Kostenlos, ergänzt den eigenen Cache gut. **Empfehlung: zusätzlich einschalten** |
| **Microsoft Connected Cache (für Unternehmen)** | Transparenter Cache für alle Microsoft-Inhalte inkl. UUP, Fallback automatisch. Braucht aber eine Registrierung im Azure-Portal und auf Windows Server WSL2. Lohnt sich bei vielen Clients oder schmaler Leitung |
| **WSUS** | Von Microsoft abgekündigt (keine Weiterentwicklung), deckt winget nicht ab. Nicht empfohlen |

## Automatik: Update-Ringe mit Wartungsfenster (optional)

Ringe stehen in der Konfiguration unter `Rings.List`. Vorbelegt (an dein Netz angepasst, bitte prüfen):

| Ring | Ziel | Zeitplan | Bedingung |
|---|---|---|---|
| Pilot | `WSCLIENT` | Mittwoch 12:00, Neustart 18:00 | – |
| Breite | OU `Computer` | Freitag 12:00, Neustart 18:00, mit Wake-on-LAN | Pilot lief in den letzten 7 Tagen, mindestens 2 Tage her, höchstens 20 % Fehler |
| Server | `SRV-DB01`, `SRV-WEB01` (aus) | Samstag 22:00, Fenster 21:00–05:00 | Breite erfolgreich, max. 10 % Fehler |

Je Ring: `Computers` **oder** `SearchBase` + `Type`, `Days`, `Time`, `Window` (z. B. `'22:00-05:00'`; außerhalb passiert nichts), `RebootMode`, `RebootAt`, `RebootServers`, `WakeOnLan`, `RequireRing`, `DelayDays`, `MaxFailedPercent`, `RequireWithinDays`, `Enabled`.

GUI-Tab **Automatik**: Übersicht (letzter Lauf, Ergebnis, nächster Termin), **Markierten Ring jetzt ausführen**, **Zeitpläne einrichten …** (fragt nach gMSA-Konto oder Benutzer/Kennwort und legt je Ring den Task `\DomainUpdate\DomainUpdate-Ring-<Name>` an), **Zeitpläne entfernen**. Ohne GUI: `Updates\Ring-Ausfuehren.cmd`, `Start-DomainUpdate.ps1 -Ring Pilot`, `Register-DURingSchedule -Credential (Get-Credential)`.

Das Konto des Tasks braucht Adminrechte auf den Zielen (WinRM). SYSTEM reicht dafür nicht.

## Benachrichtigung per Teams oder Mail (optional)

Konfiguration `Notify`: `Enabled = $true`, dazu

- **Teams:** im Kanal *Workflows › „Beim Empfang einer Webhookanforderung in einem Kanal posten“* anlegen und die URL bei `TeamsWebhook` eintragen. Nach jedem Lauf kommt eine Karte mit Zählern, Problemrechnern und offenen P1-Updates.
- **Mail:** `Mail = $true` plus `Reporting.SmtpServer`, `SmtpPort`, `SmtpUseSsl`, `MailFrom`, `MailTo`. Der HTML-Report hängt an.
- `OnlyOnProblems` meldet nur bei Fehlern/Offline/Beschäftigt, `IncludeScans` meldet auch Scans.

Prüfen: Tab **Automatik › Benachrichtigung testen**.

## Wake-on-LAN (optional)

Häkchen **Ausgeschaltete wecken (WoL)** im Tab ① (oder `WakeOnLan.Enabled = $true`, bzw. je Ring `WakeOnLan = $true`): Nicht erreichbare Computer bekommen ein Magic Packet, das Tool wartet bis zu `WaitSeconds` und nimmt die aufgewachten mit. Menü *Computer › Angehakte aufwecken* oder `Neustart\Aufwecken.cmd` weckt sofort.

Die MAC-Adressen merkt sich das Tool bei jedem Lauf (Worker ab 3.1, also einmal **Worker verteilen** bzw. einmal scannen). Alternativ `WakeOnLan.DhcpServer` setzen. Mit `ShutdownAfter = $true` werden geweckte Rechner ohne angemeldeten Benutzer nach dem Update wieder heruntergefahren. Voraussetzung: WoL im BIOS/UEFI und an der Netzwerkkarte aktiv. Über Subnetzgrenzen hinweg muss der Router gerichtete Broadcasts erlauben (`ExtraBroadcast`).

## Status je System und je Software (Tab ④)

Im Tab **3. Status je System / Software** gibt es zwei Ansichten, umschaltbar oben links:

- **je Software / Update:** eine Zeile je KB bzw. winget-Paket mit der Anzahl Rechner, davon ausstehend / läuft / installiert / Fehler, und den Namen der Rechner, auf denen es noch fehlt oder fehlgeschlagen ist. Grün = überall installiert, rot = mindestens ein Fehler.
- **je System:** eine Zeile je Computer mit denselben Zählern, den noch offenen bzw. fehlerhaften Updates, Status und Neustart-Termin.

Grundlage ist der letzte Scan plus die Ergebnisse der Installationen danach. Die Ansicht aktualisiert sich während eines Laufs. Im Tab 2 lässt sich die Liste zusätzlich **nach Computer** oder **nach Software gruppieren**. Der HTML-Report enthält die Tabelle „Je Software / Update“, dazu `BySoftware.csv`.

## Neustart und Herunterfahren – sofort oder geplant (auch Server, auch ohne Updates)

**Sofort:** Menü *Computer › Neustart / Herunterfahren › Angehakte jetzt neu starten / herunterfahren* (auch im Rechtsklickmenü und im Detailfenster) bzw. `Neustart\Neustart-Jetzt.cmd`. Abgefragt wird die Vorwarnung in Minuten (0 = sofort); danach zeigt eine Rückfrage **alle Einstellungen** (Aktion, Computer, Server dabei, Vorwarnung, Verhalten bei laufender Installation) – Standardknopf ist „Nein“. Das gilt auch für *Neustart planen*, die CMDs und die Neustart-Angaben beim Installieren.

**Neustart nach Updates steht standardmäßig auf „aus“ (None)** – in der GUI, in `Updates\Update-Lokal.cmd`, in der Konfiguration (`Reboot.Mode = 'None'`) und bei den Ringen. „Nur wenn nötig“ (IfRequired) oder „immer“ (Force) muss bewusst gewählt werden. Läuft auf einem Rechner gerade eine Installation, **wartet der Neustart, bis sie durch ist**, und startet dann mit Vorwarnung (ab v5.1.1, siehe unten). Die Spalte „Neustart“ zeigt dann „WARTET auf Installation (…)“; abbrechen mit *Geplante oder wartende Neustarts abbrechen*. Mit `!` hinter der Zahl (z. B. `5!`) bzw. `-Force` sofort ohne Prüfung.

**Geplant und wiederkehrend:** Neustart-Optionen unten im Tab ①: Datum (leer = heute bzw. morgen), Uhrzeit, Vorwarnung, „nur wenn nötig“, dazu **einmalig / täglich / wöchentlich** und **Neustart / Herunterfahren**. Wöchentlich gilt der Wochentag des gewählten Datums. Einmalige Termine laufen als Aufgabe `DomainUpdate-Reboot`, wiederkehrende als eigene Aufgabe `DomainUpdate-RebootRecurring` – beide können nebeneinander bestehen. Die Aktionen stehen im Menü *Neustart*.

| Schaltfläche | Wirkung |
|---|---|
| **Planen** | Legt auf den angehakten Computern die SYSTEM-Aufgabe an. Zum Termin wird (bei „nur wenn nötig“ nur bei ausstehendem Neustart) mit Vorwarnung neu gestartet. Läuft zu dem Zeitpunkt noch eine Installation, wartet der Neustart, bis sie durch ist. Server sind erlaubt, die Abfrage warnt dann ausdrücklich. |
| **Geplante anzeigen** | Spalte „Neustart“: Termin, Zustand (geplant / ausgeführt / abgelaufen), ob ein Neustart aussteht, letzter Start, angemeldeter Benutzer |
| **Geplante oder wartende Neustarts abbrechen** | Entfernt einmalige und wiederkehrende Aufgaben, beendet einen Neustart, der auf eine Installation wartet (`DomainUpdate-PowerNow`), und stoppt einen laufenden Countdown (`shutdown /a`). Nur den einmaligen: `Clear-DURebootSchedule -KeepRecurring` |
| **erst zum Termin** | Scannen/Installieren starten nach dem Update nicht sofort neu, sondern legen den Termin an. Für Server gilt weiterhin das Häkchen „auch Server“. |

Ohne GUI: `Neustart\Neustart-Planen.cmd`, `Neustart\Neustart-Anzeigen.cmd` bzw.

```powershell
Set-DURebootSchedule  -ComputerName SRV-DB01,SRV-WEB01 -At '13.12.2026 22:00' -WarnMinutes 5 -OnlyIfRequired
Set-DURebootSchedule  -ComputerName WSCLIENT -At '03:00' -Repeat Weekly -DaysOfWeek Sunday     # jeden Sonntag 3 Uhr
Set-DURebootSchedule  -ComputerName WSCLIENT -At '20:00' -Repeat Daily -Action Shutdown         # jeden Abend aus
Restart-DUComputer    -ComputerName WSCLIENT -WarnMinutes 5
Stop-DUComputer       -ComputerName WSCLIENT -WarnMinutes 0 -Force
Get-DURebootSchedule  -ComputerName SRV-DB01,SRV-WEB01
Clear-DURebootSchedule -ComputerName SRV-DB01
Invoke-DomainUpdate -ComputerName DESKTOP10 -RebootMode IfRequired -RebootAt '22:00'
```

In der Konfiguration: `Reboot.At = '22:00'` (gilt auch für den geplanten Wochenlauf des Workers).

## MAC-Tabelle (Aufwecken / Neustart)

Menü *Computer › Aufwecken › MAC-Tabelle bearbeiten* bzw. `Neustart\MAC-Tabelle.cmd`. Die Tabelle (`Cache\mac.json` neben den Reports) füllt sich automatisch aus jedem Scan und jeder Systemdetail-Abfrage. Dazu:

- **Manuell** eintragen oder ändern (direkt in der Tabelle, dann *Speichern*). Manuelle Einträge überschreibt kein Scan.
- **Vom DHCP-Server einlesen** (Leases und Reservierungen). Reihenfolge: zuerst `netsh dhcp` (braucht keine RSAT-Tools), dann bei einem anderen DHCP-Server direkt dort per WinRM, bei DHCP auf diesem Server das DhcpServer-Modul (RSAT-DHCP wird dafür bei Bedarf ohne Neustart nachinstalliert). Die Tools installiert auch der Link im MAC-Fenster, Menü *Hilfe › RSAT-Tools installieren* (dieser Rechner oder angehakte Admin-Clients), `Einrichtung\RSAT-Installieren.cmd` bzw. `Install-DURsatTools` (Server: Install-WindowsFeature, Windows 11: Add-WindowsCapability).
- **Per Netzwerk (ARP)** für die angehakten Computer: Name auflösen, anpingen, MAC aus der ARP-Tabelle des Servers. Ohne WinRM und ohne DHCP, aber nur für eingeschaltete Rechner im selben Subnetz.
- **Von Angehakten abfragen** (schnelle Systemabfrage ohne Software-Inventar).
- **CSV importieren / exportieren** (Spalten `ComputerName;Mac;IP;Prefix;Note`, Trennzeichen `;` oder `,`).
- **Angehakte aufwecken** direkt aus der Tabelle.

PowerShell: `Get-DUMacTable`, `Set-DUMacEntry -ComputerName PC01 -Mac 00-11-22-33-44-55 -IP 192.168.1.70`, `Remove-DUMacEntry`, `Import-DUMacTable`, `Export-DUMacTable`, `Update-DUMacTableFromDhcp`, `Update-DUMacTableFromNeighbor`.

## Detailansicht eines Systems

**Doppelklick** auf einen Computer (oder Rechtsklick › *Systemdetails anzeigen*) öffnet das Detailfenster. Es zeigt sofort den zuletzt gespeicherten Stand und fragt im Hintergrund live nach:

- **Übersicht:** letzter Start und Laufzeit, Neustart ausstehend, letztes Update, letzter Hotfix, letzter DomainUpdate-Lauf, angemeldete Benutzer, Hersteller/Modell, **Seriennummer**, Mainboard, **BIOS** (Version, Datum, UEFI, Secure Boot), TPM, **OS-Version/Build**, Installationsdatum, CPU, RAM, Grafik, Monitore (mit Seriennummer), Drucker, Akku, Defender/Virenschutz, MAC-Adressen.
- **Laufwerke:** alle Volumes mit **Füllstand als Balken** (gelb ab 75 %, rot ab 90 %), BitLocker; darunter die **Festplatten/SSDs** mit Typ (SSD/HDD), Bus (NVMe/SATA/USB), Zustand, Abnutzung, Temperatur, Betriebsstunden, Seriennummer.
- **Hardware:** CPU-Details und RAM-Module je Steckplatz.
- **USB & Geräte:** angeschlossene USB-Geräte (Tastatur, Maus, Sticks, Headsets, Drucker …).
- **Netzwerk:** Adapter, MAC, IP, Gateway, DNS, DHCP.
- **Software:** Software-Inventar mit Filter; markierte Programme direkt **deinstallieren** oder neue **installieren**.

Schaltflächen: Aktualisieren, Neu starten, Herunterfahren, Aufwecken, Geplante Neustarts, HTML-Bericht, Update-Verlauf. Ist der Rechner aus, zeigt das Fenster den gespeicherten Stand (`Cache\Systems\<Name>.json`).

Für viele Rechner auf einmal: *Computer › Systemdetails + Inventar der Angehakten erfassen*, danach *Computer › Systembericht (HTML)* oder *Software › Software-Inventar aller erfassten Computer* (Tabelle mit Filter und CSV-Export). PowerShell: `Get-DUSystemInfo`, `Get-DUSystemInfo -Cached`, `Export-DUSystemReport -Refresh -Open`.

**Export:** Menü *Computer › Systemdetails exportieren* bzw. *Exportieren …* im Detailfenster oder `Dokumentation\System-Export.cmd`. Umfang: dieser Rechner, angehakte Rechner oder alle mit gespeicherten Daten. Formate: HTML-Bericht, PDF (aus dem HTML-Bericht über Microsoft Edge headless, ersatzweise Chrome; eine Seite je Rechner), CSV-Paket für Excel (`01_Uebersicht` mit einer Zeile je Rechner, dazu Laufwerke, Festplatten, RAM, USB, Netzwerk, Software mit Spalte Computer) und JSON. Optional vorher live abfragen. PowerShell: `Export-DUSystemData -All -Format Html,Pdf,Csv -Path D:\Inventar`.

## Dokumentation Netzwerk & Domäne (ab v3.5)

Reiter **Netzwerk & Domäne** in der GUI, Menü *Netzwerk › Netzwerk & Domäne …* oder `Dokumentation\Netzwerk-Domaene-Doku.cmd`. Auf einem Domänenmitglied (am besten DC oder Update-Server) als Domänen-Admin ausführen. **RSAT wird nicht benötigt** – gelesen wird per LDAP/.NET, `netsh dhcp` und WMI; vorhandene Module (DhcpServer, DnsServer) werden zusätzlich genutzt.

Erfasst werden:

- **Gesamtstruktur und Domäne:** Funktionsebenen, alle fünf **FSMO-Rollen**, Domänencontroller mit IP, Standort, GC; Standorte mit Subnetzen; Vertrauensstellungen; Schema-Version, AD-Papierkorb, LAPS
- **Kennwortrichtlinie** (Standard + abweichende PSOs), Computer-Beitrittskontingent
- **OU-Struktur** als Baum mit Anzahl Benutzer/Computer, verknüpften GPOs und blockierter Vererbung
- **GPOs** mit Status und Verknüpfungen
- **Benutzer** (aktiv/deaktiviert, letzte Anmeldung, > 90 Tage inaktiv, Kennwort läuft nie ab), **Gruppen** mit Mitgliedern, **privilegierte Gruppen** (Domänen-/Organisations-/Schema-Admins, Administratoren, Operatoren …)
- **Computerkonten** mit Rolle (DC/Server/Client) und Betriebssystem
- **DHCP:** autorisierte Server, Bereiche und Leases (zuerst `netsh`, dann Modul/WinRM)
- **DNS:** Zonen (AD-integriert), Hosteinträge mit IP, Weiterleitungen
- **Zertifikate:** Zertifizierungsstellen (Gültigkeit, Schlüssel, Signatur), Vorlagen (veröffentlicht ja/nein), Stammzertifizierungsstellen im AD
- **Netze und Gateways:** alle bekannten Netze aus Netzwerkkarten, **AD-Standorten/Subnetzen**, **DHCP-Bereichen** und **Routen**, je Netz das **Gateway** (Standardgateway der Netzwerkkarte, DHCP-Option 3 „Router“, Next-Hop der Route). Gateways werden im Bericht eigens hervorgehoben (Kästen, rote Markierung in Grafik und Tabellen) und immer geprüft, auch ohne Ping-Antwort
- **Netzwerkscan** (optional): standardmäßig **alle bekannten Netze** (max. /24 je Netz, größere Netze nur das erste /24 – dann mit `-Subnet` gezielt angeben); nur eigene Netze mit `-LocalNetworksOnly`, Ping, DNS-Name, MAC (ARP), offene Ports (22, 53, 80, 135, 443, 445, 3389, 5985, 9100 …) → Gerätetyp (DC, Server, Client, Drucker, Netzwerkgerät …) und Abgleich „im AD ja/nein“
- **Scan aus dem jeweiligen Netz (ab v5.13):** Netze, in denen dieser Server keine eigene Netzwerkkarte hat, scannt ein verwalteter Windows-Computer, der dort steht (gefunden über DNS, DHCP-Leases und den letzten Scan, Server vor Arbeitsplätzen, bis zu drei Versuche). Nur so sind dort **MAC-Adressen, Hersteller und das Standardgateway** sichtbar. Der Scan läuft einmalig über WinRM, auf dem Computer wird nichts installiert. Ohne passenden Computer scannt der Server wie bisher über den Router, und beim Netz steht der Grund. Einstellungen in der Config unter `Network`: `SubnetScan`, `SubnetWorker` (Computer fest vorgeben), `SubnetGateway` (Gateway fest vorgeben).

Ausgabe: HTML-Bericht mit **Topologie-Grafik** (Domäne → DCs mit FSMO → Server/CA/DHCP → Netze), Kennzahlen-Kacheln, OU-Baum und Balkendiagrammen, dazu PDF (Querformat), CSV-Paket mit 18 Tabellen (u. a. 15_Netzwerkgeraete mit Hersteller/Modell/Toner, 16_Netze, 17_Gateways, 18_Aenderungen) und JSON. Im Reiter: Kacheln, Ansicht je Tabelle mit Filter. **Weboberflächen** (Ports 80, 443, 8080, 8443, 8000, 4443, 10443) von Geräten und Gateways öffnen sich per Doppelklick oder Rechtsklick (*Weboberfläche öffnen*, *Alle Weboberflächen*, *IP kopieren*, *Als Computer übernehmen*); im HTML-Bericht stehen sie als Links in der Spalte „Weboberfläche“. Beim Export der Systemdetails kann die Domänen-Dokumentation mit einbezogen werden (Häkchen *Netzwerk & Domäne einbeziehen*, Unterordner `Netzwerk_Domaene`).

```powershell
Get-DUDomainDoc                                  # erfassen inkl. Netzwerkscan (Cache\Domain\domain.json)
Get-DUDomainDoc -NoNetworkScan                   # nur AD/DHCP/DNS/CA
Get-DUDomainDoc -Subnet 192.168.1.0/24,192.168.2.0/24   # nur diese Netze
Get-DUDomainDoc -LocalNetworksOnly               # nur die Netze der eigenen Netzwerkkarten
Export-DUDomainDoc -Format Html,Pdf,Csv -Open    # aus dem gespeicherten Stand
Export-DUDomainDoc -Refresh -Path D:\Doku
Invoke-DUNetworkScan -Subnet 192.168.1.0/24 | Format-Table
Export-DUSystemData -All -IncludeDomain -Format Html,Pdf,Csv
```

Hinweis: Der Bericht enthält Benutzer- und Gruppenlisten – vertraulich ablegen.

**Netzwerkscan ab v3.6:** zu jedem Gerät der **MAC-Hersteller** (IEEE-Liste, einmal laden: Menü *Netzwerk → MAC-Herstellerliste aktualisieren* bzw. `Update-DUOuiList`; zufällige/private MACs von Handys werden erkannt), die **offenen Dienste** mit Namen (RDP, SMB, Drucker 9100/IPP, SQL, SSH, VNC …) und per **SNMP** (v2c, Community `Network.SnmpCommunity`, Standard `public`) Modell, Seriennummer, Standort, Seitenzähler und **Toner-/Verbrauchsmaterial-Füllstände** von Druckern, Switches und NAS. Ansicht *Drucker (SNMP)* im Reiter, Tabelle im Bericht. SNMP abschalten: `Network = @{ Snmp = $false }`.

**Änderungserkennung (ab v3.6):** Jeder Scan wird mit dem letzten verglichen und mit der Liste bekannter Geräte (`Cache\Domain\known-devices.json`). Gemeldet werden **neue unbekannte Geräte**, verschwundene Geräte, geänderte IP/Name und neu geöffnete oder geschlossene Dienste – im Bericht (Abschnitt *Änderungen seit dem letzten Scan*, CSV `18_Aenderungen`), im Reiter (Ansichten *Änderungen seit letztem Scan* und *Bekannte Geräte*) und im Verlauf `Cache\Domain\changes.csv`. Neue unbekannte Geräte werden per Teams/Mail gemeldet (`Network.NotifyChanges`, alle Änderungen: `Network.NotifyAllChanges = $true`). Der erste Scan ist der Ausgangsstand (alles bekannt, keine Meldung). Geräte freigeben: Rechtsklick *Gerät als bekannt freigeben* oder `Set-DUKnownDevice -Key 192.168.1.50 -Approved -Note 'Drucker Empfang'`.

## Fernzugriff per Rechtsklick (ab v3.6)

In der Computerliste (Rechtsklick → *Fernzugriff (markierte Zeile)*), im Reiter *Netzwerk & Domäne* und im Detailfenster (Knopf *Fernzugriff*): **Remotedesktop**, **Computerverwaltung**, **Dienste**, **Ereignisanzeige**, **Laufwerk C$** im Explorer, **PowerShell-Sitzung** (bei gespeicherten Zugangsdaten mit Kennwortabfrage für dieses Konto) und **Dauer-Ping**.

## Sicherheitsampel, Lizenzen/Garantie und Ereignisprotokoll (ab v3.6)

Wird zusammen mit den Systemdetails erfasst (*Systemdetails + Inventar erfassen*, Detailfenster *Aktualisieren* oder Menü *Prüfen und Überwachen → Sicherheitsampel der Angehakten neu erfassen*). Ältere gespeicherte Systemdetails haben diese Daten noch nicht – einmal neu erfassen.

- **Rot**: BitLocker aus, Echtzeitschutz aus, Virensignaturen älter als 7 Tage, Firewall aus, Gastkonto aktiv, SMBv1 aktiv, UAC aus, kritische Updates (P1, KEV) seit mehr als 3 Tagen offen, letztes Windows-Update älter als 60 Tage
- **Gelb**: Secure Boot aus, kein TPM, Signaturen älter als 2 Tage, mehr als 3 lokale Administratoren, lokale Konten mit „Kennwort läuft nie ab“, Windows nicht aktiviert, Bluescreens, viele Fehlanmeldungen, offene Updates, letztes Update älter als 35 Tage
- **Lizenzen**: Windows-Aktivierung, OEM-Key im BIOS, Office (auch Microsoft 365 Click-to-Run), Lizenzkanal; **Garantie**: Link zur Garantieabfrage des Herstellers mit Seriennummer (Dell, Lenovo direkt; HP, Fujitsu, Microsoft, Acer, Asus, Terra Startseite der Abfrage – eine automatische Abfrage gibt es nur mit Hersteller-API-Schlüssel)
- **Ereignisse** (Standard 7 Tage, `Documentation.EventDays`): Systemfehler, Anwendungsfehler, Bluescreens, unerwartete Abschaltungen, Stromausfälle (Kernel-Power 41), fehlgeschlagene Anmeldungen (4625) mit den häufigsten Konten, häufigste Fehler mit Meldung

Anzeige: Detailfenster Reiter *Sicherheit & Lizenzen* und *Ereignisse*, Menü *Prüfen und Überwachen → Sicherheitsampel …* (Tabelle aller Rechner, CSV-Export), Bericht `Dokumentation\Sicherheitsampel.cmd`.

```powershell
Get-DUSecurityStatus -All | Format-Table Computer, Ampel, Gruende -Wrap
Get-DUSecurityStatus -ComputerName PC02 -Refresh
Export-DUSecurityReport -All -Format Html,Pdf,Csv -Open
```

## Dokumentation zeitgesteuert per Mail (ab v3.6)

Monatlich (Standard am 1. um 06:00) Netzwerk & Domäne inkl. Scan und Änderungen, Systemdetails aller Rechner und Sicherheitsampel erstellen und per Mail mit PDF im Anhang senden (zusätzlich Kurzmeldung an Teams, wenn `Notify.TeamsWebhook` gesetzt ist). Voraussetzung: `Reporting.SmtpServer` und `MailFrom` in der Konfiguration. Einrichten über `Dokumentation\Doku-Zeitplan.cmd` (auch *J = jetzt testen*) oder Menü *Computer → Dokumentation zeitgesteuert*. Der Task `\DomainUpdate\DomainUpdate-Dokumentation` läuft täglich und arbeitet nur am eingestellten Tag.

```powershell
Register-DUDocSchedule -DayOfMonth 1 -Time 06:00 -GmsaAccount 'CONTOSO\gmsa-update$' -MailTo it@firma.de
Invoke-DUDocumentationRun -MailTo it@firma.de        # sofort
Unregister-DUDocSchedule
```

## Gruppenrichtlinien, Kennwortrichtlinie und Laufwerke (ab v3.7)

Menü **Richtlinien** in der GUI bzw. CMDs im Ordner `Richtlinien\`. Anzeigen geht ohne RSAT (AD und SYSVOL werden direkt gelesen), Ändern braucht die RSAT-Tools *Gruppenrichtlinienverwaltung* und *AD-Modul* (Hilfe → RSAT-Tools installieren). **Jede Änderung zeigt vorher eine Vorschau, fragt nach (Standard Nein) und sichert vorher** (Backup-GPO nach `Cache\GpoBackup\<Zeit>`, PSOs als JSON); Wiederherstellen über *GPO-Sicherungen / Wiederherstellen*.

- **GPOs**: Liste mit Status, Verknüpfungen, Art der Einstellungen und Versionen; HTML-Bericht je GPO, Bearbeiten im Gruppenrichtlinien-Editor, neu anlegen, kopieren, verknüpfen, Verknüpfung entfernen/ausschalten/erzwingen, Benutzer-/Computerteil deaktivieren, löschen (Default-Richtlinien sind geschützt).
- **Kennwortrichtlinie**: Prüfung der Domänenrichtlinie und aller PSOs mit Ampel gegen die **Microsoft Security Baseline** (14 Zeichen, Chronik 24, kein Ablaufzwang, Sperre nach 10 Fehlversuchen für 10 Minuten) oder eine **Orientierung am BSI IT-Grundschutz ORP.4** (12 Zeichen, kein Wechsel ohne Anlass; die konkreten Werte legt die Organisation selbst fest). Dazu: Konten mit „Kennwort läuft nie ab“, „Kennwort nicht erforderlich“, umkehrbarer Verschlüsselung, Alter des krbtgt- und Administrator-Kennworts, fehlende PSO für Admins, weitere GPOs mit Kennwortrichtlinie auf Domänenebene. *Empfehlung übernehmen* schreibt in die **Default Domain Policy** (nur dort wirkt die Domänen-Kennwortrichtlinie) und setzt die Werte sofort am Domänenobjekt. Bestehende Kennwörter bleiben gültig, die neue Länge gilt beim nächsten Wechsel.
- **Kennwortrichtlinie – eigene Werte (ab v4.2)**: dritte Option **E = Eigene Werte**. Alle Werte (Länge, Komplexität, Chronik, max./min. Alter, Sperrschwelle, Sperrdauer, Zähler-Zurücksetzen) werden abgefragt, **vorbelegt mit den aktuellen Werten der Domäne**, zum Vergleich daneben Microsoft und BSI (Knöpfe „Microsoft-/BSI-Werte eintragen“). Danach Prüfung gegen die eigenen Werte, Übernahme nur nach Vorschau und Rückfrage. Länge über 14: DomainUpdate setzt zusätzlich „Grenzwerte für die minimale Kennwortlänge lockern“ (Microsoft KB 4557232). In der CMD: `Kennwortrichtlinie.cmd` → `E`; PowerShell: `$v = Read-DUPasswordPolicyValues; Test-DUPasswordPolicy -Values $v; Set-DUPasswordPolicy -Values $v -WhatIf`.
- **Laufwerkszuordnungen (ab v4.2: zuerst der Bestand)**: zuerst werden **alle bestehenden** Zuordnungen angezeigt – aus den Gruppenrichtlinien-Einstellungen **jeder GPO** (mit Gruppe(n), Systemen, GPO und Verknüpfung) und aus Anmeldeskripten (NETLOGON sowie Anmelde-/Startskripte in GPOs). Dann: **Ändern** (Doppelklick/rechte Maustaste; in derselben GPO, derselbe Eintrag, alle übrigen Einstellungen bleiben erhalten, vorher Backup-GPO), **Entfernen**, **GPO im Editor öffnen**, **Skript öffnen** (Skript-Einträge werden im Skript geändert). **Neu** schlägt die GPO vor, die bereits Laufwerke enthält (sonst *DomainUpdate - Laufwerke*, wird bei Bedarf angelegt und verknüpft); doppelt belegte Buchstaben werden vorher gemeldet. Gefiltert per Sicherheitsgruppe, standardmäßig **nur auf Arbeitsplätzen**. PowerShell: `Set-DUDriveMap -GpoName … -Uid … -Path … -WhatIf`.
- **Vorschläge**: liest die Freigaben aller Server mit Freigabe- und NTFS-Rechten und schlägt vor, welches Laufwerk für wen auf welchen Systemen sinnvoll ist (H: persönlich mit %USERNAME%, G: Firmendaten, P: gemeinsam, S: Scans, T: Austausch, Abteilungsfreigaben nur für die berechtigte Gruppe, Software/Backup/Profile **nicht** verbinden). Grundsatz: Laufwerke nur auf Arbeitsplätzen und Terminalservern, **auf Servern und DCs keine Laufwerke** (Zugriff per UNC). Jeder Vorschlag wird einzeln übernommen und bestätigt.
- **Bericht**: *Richtlinienbericht* (HTML/PDF/CSV) mit Kennwortprüfung, PSOs, GPOs, Laufwerken und Vorschlägen.

```powershell
Get-DUGpo | Format-Table Name, Status, LinkedTo
Test-DUPasswordPolicy -Profile Microsoft | Format-Table Einstellung, Ist, Empfehlung, Bewertung
Set-DUPasswordPolicy -Profile Microsoft -WhatIf          # Vorschau
New-DUPasswordPso -ForAdmins
Get-DUDriveMap | Format-Table Letter, Path, Filters, Source
Get-DUDriveSuggestion | Format-Table Letter, Path, Target, Systems, Reason -Wrap
New-DUDriveMap -Letter G -Path '\\SERVER01\Daten' -Label 'Daten' -Group 'Domänen-Benutzer' -WhatIf
Export-DUPolicyReport -Format Html,Pdf,Csv -Open
```

## Benutzer, Gruppen, persönliche Laufwerke und Ordnerumleitung (ab v3.8, optional)

Menü **Benutzer** in der GUI bzw. Ordner `Benutzer\`. Anzeigen ohne RSAT, Ändern mit RSAT AD. Jede Änderung zeigt eine Vorschau, fragt nach (Standard Nein) und sichert vorher den Stand (`Cache\AdBackup`, JSON).

- **Benutzer anlegen / kopieren**: Formular mit Vor-/Nachname, Anmeldename (automatisch nach `Users.LoginPattern`, Standard `vorname.nachname`, Umlaute werden ersetzt), Vorlage und OU. Eine Kopie übernimmt OU, Gruppen, Abteilung, Firma, Adresse, Anmeldeskript sowie Profil- und Basisordner mit dem neuen Namen. Das Startkennwort (16 Zeichen) wird erzeugt, **einmal angezeigt und in die Zwischenablage kopiert** – nicht gespeichert, nicht protokolliert; Wechsel bei der ersten Anmeldung.
- **Weitere Aktionen**: Gruppen eines anderen Benutzers übernehmen (z. B. Nachfolger), zu Gruppen hinzufügen, aktivieren/deaktivieren, entsperren, Kennwort zurücksetzen, persönliches Laufwerk anlegen.
- **Gruppen**: anlegen (global/lokal/universal), kopieren (mit oder ohne Mitglieder, Mitgliedschaften werden übernommen), Mitglieder hinzufügen/entfernen. Warnung bei privilegierten Gruppen.
- **Persönliche Laufwerke**: *Freigabe für persönliche Laufwerke einrichten* legt Ordner und Freigabe `Home$` an – mit den von Microsoft empfohlenen Rechten (Admins/SYSTEM Vollzugriff, ERSTELLER-BESITZER auf Unterordner, Benutzer dürfen im Stamm nur ihren Ordner anlegen) und zugriffsbasierter Aufzählung (jeder sieht nur seinen Ordner). Die bisherigen Rechte des Ordners werden gesichert. Je Benutzer wird der Ordner angelegt (Benutzer: Ändern) und als Basisordner (z. B. H:) im Konto eingetragen. Stammpfad dauerhaft: `Users = @{ HomeRoot = '\\SERVER01\Home$' }`.
- **Ordnerumleitung**: richtet Freigabe `Umleitung$` (gleiche Rechte) und die GPO *DomainUpdate - Ordnerumleitung* ein, verknüpft sie mit der Benutzer-OU und öffnet den Editor zusammen mit einer Schritt-für-Schritt-Anleitung (Stammpfad, Optionen). Die Auswahl der Ordner erfolgt im Editor, weil Microsoft das Dateiformat der Ordnerumleitung nicht vollständig dokumentiert – so bleibt es sicher. Vorhandene Ordnerumleitungen werden aus allen GPOs gelesen und angezeigt.

```powershell
New-DUUser -GivenName Anna -Surname Muster -Template m.mueller -WhatIf
New-DUUser -GivenName Anna -Surname Muster -Template m.mueller -HomeRoot '\\SERVER01\Home$'
Set-DUUser -SamAccountName anna.muster -ResetPassword
New-DUGroup -Name GG-Einkauf -CopyFrom GG-Buchhaltung -CopyMembers $false
Set-DUGroupMember -Group GG-Buchhaltung -Add anna.muster
Copy-DUGroupMembership -From max.alt -To anna.muster -WhatIf
New-DUUserShare -ComputerName SERVER01 -LocalPath D:\Home -ShareName 'Home$'
New-DUFolderRedirection -ComputerName SERVER01 -LocalPath D:\Umleitung -LinkTo 'OU=Benutzer,DC=contoso,DC=local'
Get-DUFolderRedirection
```

## Sicherheitsvorlagen per GPO: Defender, Microsoft 365 Apps, Edge, Chrome (ab v4.3, optional)

Menü **Richtlinien › Sicherheitsvorlagen** bzw. `Richtlinien\Sicherheitsvorlagen.cmd`.

- **Bestand zuerst:** Gelesen werden die Registrierungs-Richtlinien (Registry.pol, Computer- und Benutzerteil) **aller GPOs**. Je empfohlener Einstellung stehen Soll, Ist, die GPO, in der sie steht, eine Begründung und den **Herstellerlink** (Microsoft Learn bzw. Google), anklickbar. Ampel: grün = wie empfohlen, gelb = abweichend/widersprüchlich (mehrere GPOs), blau = nicht gesetzt.
- **Ebenen:** *Basis* (unkritisch), *Empfohlen* (Microsoft Security Baseline bzw. Chrome Enterprise Security Guide), *Streng* (kann Benutzer einschränken, z. B. Erweiterungen sperren, Kennwortmanager aus).
- **Inhalt:** Defender (Echtzeit-, Cloud-, PUA-, Netzwerkschutz, Cloud-Schutzstufe, ASR-Regeln: Standardregeln blockieren, übrige erst überwachen, bei *Streng* blockieren), Microsoft 365 Apps (Makros aus dem Internet blockieren, VBA-Warnungen, keine vertrauenswürdigen Netzwerkorte, geschützte Ansicht, automatische Updates), Edge (SmartScreen, Zertifikatfehler, Baseline-Einstellungen, Updates), Chrome (Safe Browsing, Downloads, Hintergrundmodus, Updates).
- **Setzen:** markierte Einstellungen oder ein ganzes Produkt; vorgeschlagen wird die GPO, die schon Einstellungen des Produkts enthält, sonst *DomainUpdate - <Produkt>* (wird angelegt und mit der Domäne verknüpft). Vorschau, Rückfrage, Backup-GPO; Hinweis, wenn andere GPOs dieselbe Einstellung anders setzen. Benötigt RSAT Gruppenrichtlinienverwaltung (`Set-GPRegistryValue`).
- **Eigene Werte (ab v5.3):** Jeder Wert ist änderbar, auch nach dem Setzen. Abweichende Werte werden als *Ihre Werte* in `DomainUpdate\Config\Sicherheitswerte.json` gespeichert und sind danach der Maßstab für die Prüfung (Spalte *Quelle*: eigener Wert / Empfehlung) und die Vorbelegung beim erneuten Setzen. Sie werden nie von der Empfehlung oder einem Update überschrieben. *Markierte bzw. Alle bearbeiten / erneut setzen* öffnet auch bereits gesetzte Einstellungen; *Markierte: eigenen Wert entfernen* macht die Empfehlung wieder zum Maßstab.
- **ADMX-Vorlagen:** Prüfung des Zentralspeichers mit Download-Links (Edge, Chrome, Office) und Kopieren aus einem entpackten Ordner (vorher Sicherung nach `Cache\AdmxBackup`).

```powershell
Test-DUGpoBaseline -Level Empfohlen | Format-Table Produkt, Einstellung, Status, Ist, Soll, GPO
Set-DUGpoBaseline -Product Edge -Level Empfohlen -WhatIf
Set-DUGpoBaseline -Product Defender -Id DEF01, DEF02, DEF04
Set-DUGpoBaseline -Product Defender -Id DEF31 -Values @{ DEF31 = 30 }   # eigener Wert, wird gemerkt
Set-DUSecurityValue -Id DEF31 -Value 30                                 # nur merken, setzt nichts
Get-DUSecurityValue                                                      # Ihre Werte anzeigen
Set-DUGpoBaseline -Product Edge -Force                                   # erneut setzen, auch bereits gesetzte (mit Ihren Werten)
Test-DUAdmxStore
```

## Fernzugriff: RDP oder TeamViewer (ab v4.3)

Im Fernzugriff-Menü (Computerliste, Netzwerkplan, Detailansicht) gibt es neben **Remotedesktop** die **TeamViewer-Sitzung**: Die TeamViewer-ID wird per WinRM vom Zielrechner gelesen und das lokale TeamViewer mit dieser ID gestartet. Ist kein TeamViewer installiert, wird RDP angeboten; fehlt TeamViewer auf dem Admin-Rechner, landet die ID in der Zwischenablage. PowerShell: `Get-DUTeamViewerId -ComputerName PC02`.

## Ereignisse in den Systemdetails (ab v4.3.1)

Reiter *Ereignisse*: die 20 häufigsten Fehler der letzten Tage mit **vollständigem Meldungstext** (früher nur die erste Zeile, z. B. bei NETLOGON 5719 oder Dienst-Fehlern 7000/7023 fehlte der eigentliche Grund). Doppelklick öffnet den ganzen Text zum Lesen und **Kopieren** sowie die Suche nach dieser Ereignis-ID auf Microsoft Learn. Gespeicherte Daten älterer Versionen enthalten nur den Anfang – einmal *Aktualisieren (live)*.

## Geräte-Hygiene: Arbeitsstationen und Server (ab v4.4, optional)

Menü **Prüfen und Überwachen → Arbeitsstationen und Server** (angehakte Geräte, sonst alle Computer aus dem AD) bzw. `Geraete-Hygiene\Geraete-Pruefung.cmd`. Die Prüfung ändert nichts; sie fragt die Geräte per WinRM ab. Jede Zeile hat Ampel, Empfehlung und einen **Link zur Herstelleranleitung** (Microsoft); Zeile anklicken zeigt alles unten im Detailbereich.

- **Informationen**: System/Build, letzter Start, Starts und Herunterfahren/Neustarts (wer, womit), letzte Benutzeranmeldungen, lokale Administratoren.
- **Betrieb**: unterstütztes Betriebssystem, ausstehender Neustart bzw. lange Laufzeit, freier Platz, Temp-Ordner (Größe, löschbarer Anteil), letztes Update, Zeitquelle.
- **Schutz**: Microsoft Defender (Echtzeitschutz, Signaturalter, Manipulationsschutz) bzw. Fremd-Virenschutz, Firewall je Profil, BitLocker, Secure Boot/TPM, VBS/Credential Guard.
- **Konten**: Windows LAPS (Kennwort im AD, Ablauf), weitere lokale Administratoren, eingebautes Administrator-Konto, Gastkonto.
- **Härtung** (optional): SMBv1, WDigest, LSA-Schutz, PowerShell 2.0, LLMNR, Remotedesktop mit NLA.
- **Protokolle / Auffälligkeiten** (Standard 14 Tage): unerwartete Neustarts, Bluescreens, Datenträgerfehler, gehäufte Fehlanmeldungen (Konto und Quelle), gelöschte Ereignisprotokolle, neu installierte Dienste, Defender-Funde und eine **Anomalie-Erkennung**: Fehler der letzten 24 Stunden gegenüber dem Tagesmittel davor sowie neu aufgetretene Fehlerquellen.

**Korrekturen** (Rechtsklick → *Korrigieren …* bzw. `Geraete-Korrektur.cmd`): Temp-Ordner leeren (Dateien älter als 7 Tage, auch `Temp-Leeren.cmd`), Defender-Signaturen, Firewall an, SMBv1 aus, Gastkonto aus, WDigest aus, NLA an, Zeit über Domäne; als **Härtung** gekennzeichnet: PowerShell 2.0 aus, LSA-Schutz, LLMNR aus. Immer Vorschau, Rückfrage (Standard Nein) und vorher Sicherung der alten Werte (`Cache\AdBackup\<Zeit>\Geraete_<Korrektur>.json`); **rückgängig** mit *Rückgängig machen …* bzw. `Restore-DUDeviceHealthFix -Path`. Das Tool startet nie selbst neu. Bericht (HTML/PDF/CSV) über das Menü oder `Export-DUDeviceHealthReport`.

**Lokales Admin-Konto WS_Admin**: Empfohlen ist **Windows LAPS** (Menü *Sicherheit → WS_Admin per Windows LAPS einrichten* bzw. `LAPS-Einrichten.cmd`). Das Tool erweitert auf Wunsch einmalig das AD-Schema (nicht rückgängig zu machen, Schema-Admins), gibt den Computern der gewählten OUs das Recht, ihr Kennwort ins AD zu schreiben, und legt die GPO *DomainUpdate - LAPS* an (Sicherung im AD verschlüsselt, Wechsel alle 30 Tage, 16 Zeichen, nach Benutzung neu setzen und abmelden). Auf Windows 11 24H2 und Server 2025 legt Windows das Konto **WS_Admin selbst an** und verwaltet es (automatische Kontoverwaltung). Kennwort anzeigen bzw. sofort neu setzen: *LAPS: Stand / Kennwort anzeigen* – Kennwörter werden nie protokolliert. Ohne LAPS gibt es als Notlösung *lokales Konto WS_Admin anlegen* (eigenes Zufallskennwort je Gerät, nur einmal angezeigt, nicht gespeichert).

Einstellungen im Abschnitt `DeviceHealth` der Konfiguration (optional; ohne Abschnitt gelten die Standardwerte): Zeitraum, Temp-Alter, Schwellwerte, Kontoname, erlaubte zusätzliche Admins, Ausnahmen.

## Neu in v5.13.0: weniger Fehlalarme bei Rot, Netzwerkscan aus jedem Subnetz

- **Loganalyse:** Die Grenzwerte gelten jetzt immer je 7 Tage. Bei längeren Zeiträumen zählt die schlimmste Woche, nicht die Summe. Ein Lauf über 31 Tage ist damit nicht mehr strenger als einer über 7 Tage. Ein kurzer Angriff irgendwo im Monat bleibt rot. Eigene Schwellen (`Thresholds`) gelten ebenso je 7 Tage.
- **Kritische Updates (P1):** gelb mit Datum („wird rot am …“), nach 3 Tagen rot. Ist der Computer aus dem Internet erreichbar, sind sie in der Sicherheitsampel sofort rot. Die Frist zählt ab dem ersten Lauf, der das Update gemeldet hat.
- **Virenschutz ausgeschaltet (L22):** Fehler beim Signatur-Update zählen nicht mehr mit, sie stehen gelb in der eigenen Zeile L29. Ist der Echtzeitschutz bei der Prüfung aus und kein anderer Virenschutz aktiv, ist L22 sofort rot.
- **Virensignaturen veraltet:** Ist ein anderer Virenschutz statt Defender aktiv, wird das Alter der Defender-Signaturen nicht mehr gewertet.
- **Schadsoftware gefunden (L21, E07, E39):** Belegt das Defender-Protokoll, dass jede Fundstelle gesäubert, in Quarantäne verschoben oder entfernt wurde, ist es nur noch ein Hinweis. Zugelassene, gescheiterte, zurückgeholte und erneut gefundene Funde bleiben rot, ebenso Funde nach einer Anmeldung aus dem Internet (E39).
- **Netzwerkscan aus dem jeweiligen Netz:** Netze, in denen der Server nicht selbst steht, scannt ein verwalteter Windows-Computer von dort. Damit sind MAC-Adressen, Hersteller und Gateway sichtbar. Ohne passenden Computer läuft der Scan wie bisher, und beim Netz steht der Grund. Abschalten: `SubnetScan = $false` in der Config unter `Network`.
- **Netzwerkplan:** NAS-Geräte, Virtualisierungshosts und FRITZ!Repeater werden richtig eingeordnet, unlesbare Gerätenamen und falsche DNS-Rückwärtseinträge stehen als Hinweis in der Dokumentation. NAS galten bisher oft als Windows und fehlten in der Prüfung der Netzwerkgeräte. Dort können deshalb neue gelbe oder rote Punkte erscheinen.

## Neu in v5.12.4: Loganalyse zählt fehlerfreie Laufwerke nicht mehr als Fehler

- **Fehler behoben:** Die Loganalyse meldete „Dateisystemfehler (NTFS beschädigt)“ (L02) rot, obwohl Windows nur bestätigt hatte, dass das Laufwerk fehlerfrei ist (Ereignis 98 als Information, zum Beispiel nach jedem Start). Gezählt wird das Ereignis 98 jetzt nur noch, wenn Windows es als Warnung oder Fehler schreibt. Echte Dateisystemfehler (55, 137, 140) meldet die Regel wie bisher.
- Die Ereignissuche zu einer Meldung zeigt dieselbe Auswahl.
- Liste der Prüfsummen eigener Skripte ergänzt, damit Protokolle der Vorversionen nicht als fremde Skripte gelten.

## Neu in v5.12.3: winget wird wieder zuverlässig erkannt

- **Fehler behoben:** Update-Läufe und Suchen meldeten „winget vorhanden, startet aber im SYSTEM-Kontext nicht“, obwohl winget in Ordnung war. Der Worker beendete winget bei der Versionsabfrage zu früh und hielt das für einen Fehler. Auf betroffenen Computern fehlten deshalb die Programm-Updates über winget, Windows-Updates liefen normal. Eine Reparatur des App-Installers ist dafür nicht nötig.
- **Startet winget wirklich nicht,** steht jetzt der Fehlercode in der Meldung.
- **Patchstand:** Scheitert die Suche nach Updates, gilt der Computer nicht mehr als aktuell, nur weil nichts gefunden wurde. Einzelne Computer können dadurch gelb oder rot werden.
- Der Worker (3.7.1) aktualisiert sich beim nächsten Lauf vom Server aus.

## Neu in v5.12.2: alte oder nie eingerichtete Windows Server-Sicherung

- **Nie eingerichtet:** Ist auf einem Server nur das Feature *Windows Server-Sicherung* installiert, aber keine Sicherung eingerichtet, zählt es nicht mehr als fehlgeschlagene Sicherung. Gibt es auch sonst keine Sicherung, bleibt der Server rot.
- **Veraltet:** Ist eine andere Sicherung nachweislich aktuell (Veeam, ActiveImage Protector oder der Host), ist eine alte Windows Server-Sicherung nur noch ein Hinweis, auch wenn ihr Zeitplan noch aktiv ist. Lief sie in den letzten 30 Tagen noch erfolgreich, wird es gelb. Ohne diesen Nachweis bleibt es rot.
- **Virtuelle Server** mit veralteter eigener Windows-Sicherung werden jetzt zusätzlich über ihren Host bewertet.

## Neu in v5.12.1: Protokoll von ActiveImage Protector richtig auslesen

- **Protokoll je Auftrag:** Die Prüfung liest jetzt die Protokolldateien von ActiveImage Protector (`Logs\VMBackup` und `Logs\Backup` im Programmordner), sonst `aip.log`, sonst wie bisher das Windows-Ereignisprotokoll. Dort stehen Erfolge nur, wenn es in AIP eingeschaltet ist. Die Zeiten in AIP sind UTC und werden umgerechnet.
- **Es zählt nur das Ende eines Auftrags:** Exit Code 0 ist erfolgreich, -2 eine Warnung, alles andere ein Fehler. Der Beginn (*Creating image using*) und der Zusatz *0 (Vorgang erfolgreich)* zählen nicht mehr als Erfolg.
- **Überprüfung ist keine Sicherung:** Eine erfolgreiche Image-Überprüfung zählt nicht als Sicherung. Schlägt sie nach einer Sicherung fehl, wird es gelb.
- **Laufende und wartende Aufträge** sind weder Fehler noch Erfolg und werden höchstens gelb angezeigt. Nach 24 Stunden ohne Ende zählt wieder die letzte fertige Sicherung.
- **Abgebrochene Sicherungen** (Ereignis 1201, Neustart während der Sicherung) gelten als fehlgeschlagen. Ein fehlgeschlagener Auftrag bleibt rot, auch wenn danach ein anderer Auftrag erfolgreich war.
- **VMs in Auftragsnamen:** Auch Namen wie `HOST_VM_VM Backup` werden der VM zugeordnet.
- **Lizenz (B12):** Hinweis, wenn die AIP-Lizenz in höchstens 30 Tagen abläuft oder die Online-Aktivierung fehlschlägt. Gelb erst ab 3 Tagen vor dem Ablauf, weil der Hersteller Lizenzen meist selbst verlängert.
- Hosts mit `Host-Sicherung.cmd`: nach dem Update dort einmal neu ausführen, damit auch der Host die neue Auswertung nutzt.

## Neu in v5.12.0: Dienste und Aufgaben von Ninite nur noch als Hinweis

- **Loganalyse, neuer Dienst (L18)** und **Angriffsprüfung (E34, E35)**: Stammt die gestartete Datei nachweislich von Ninite, zählt der Eintrag nicht mehr als Gelb oder Rot. Er bleibt als Hinweis sichtbar, in der Loganalyse als Zeile **L87**.
- Entscheidend ist die gültige digitale Signatur des Herstellers, geprüft auf dem Computer selbst. Dienstname, Dateiname und Ordner zählen nie, denn die kann ein Angreifer nachmachen.
- **Im Zweifel bleibt die bisherige Einstufung:** Datei nicht signiert, verändert, schon gelöscht oder erst nach dem Dienst hingelegt, Start über eine Befehlszeile oder Freigabe, fremde Programmbibliothek im selben Ordner. Nach einer Anmeldung aus dem Internet zählt in der Angriffsprüfung auch echtes Ninite.
- Ninite löscht seine Dateien nach der Installation. Eine bestandene Prüfung merkt sich das Toolkit darum 40 Tage lang für genau diesen Eintrag (`DomainUpdate\Config\Herkunft.json`).
- Der **Ninite Agent** erlaubt Fernverwaltung und wurde auch schon von Angreifern benutzt. Der Hinweis erinnert daran, dass er zum eigenen Ninite-Konto gehören muss.
- Eigene Skripte: Die Prüfsummen enthalten jetzt alle Versionen bis Toolkit 5.11.0 und Plus 0.49.0.

## Neu in v5.11.0: einzelne Dinge aus der AD-Kopie zurückholen

- Menü *Prüfen und Überwachen → AD-Kopie: einzelne Dinge zurückholen* oder `Ueberwachung\AD-Wiederherstellung.cmd`. Ablauf: Kopie wählen, mit dem heutigen Stand vergleichen (ändert nichts), auswählen, Vorschau, Rückfrage.

| Bereich | Was zurückkommt | Grenzen |
|---|---|---|
| Gruppenrichtlinien | gelöschte samt Verknüpfungen, geänderte mit allen Einstellungen | Reihenfolge der Verknüpfungen danach prüfen |
| DNS | fehlende Zonen, fehlende und geänderte feste Einträge | dynamische Einträge tragen die Computer selbst ein; mehrteilige TXT-Einträge nur zum Nachsehen |
| Benutzer, Gruppen, Computer, OUs, Kontakte | gelöschte mit ihrer alten Kennung (SID), Angaben, Mitgliedschaften; geänderte Angaben einzeln | nur bis zum Ende der Löschfrist des AD (meist 180 Tage); eine OU kommt ohne Inhalt, die Objekte darin mit auswählen |
| Anmeldeskripte | Dateien in NETLOGON | |

- **AD-Papierkorb einschalten.** War er beim Löschen aus, hat ein zurückgeholter Benutzer kein Kennwort und bleibt deaktiviert, bis eines gesetzt ist. Ein Computer muss dann neu in die Domäne.
- Bei vorhandenen Gruppen werden fehlende Mitglieder nur ergänzt, nie welche entfernt. Vor jeder Änderung an Vorhandenem wird der bisherige Stand auf dem Domänencontroller gesichert (`C:\ProgramData\WinDomainToolkit-ADVorher`).
- **Geht nicht:** eine Domäne ohne laufenden Domänencontroller wiederherstellen, Kennwörter zurückholen, geänderte Rechte an Objekten zurücksetzen. Fallen alle Domänencontroller aus, braucht es deren Abbild- oder Systemstatus-Sicherung.
- Einrichten im Menü fragt jetzt auch nach der **Anzahl der Kopien** und schlägt die bisherigen Werte vor.
- **Datensicherung:** Findet die Prüfung für einen Domänencontroller keine andere Sicherung, weder auf ihm noch auf seinem Host, zählt eine aktuelle AD-Kopie als Datensicherung („Datensicherung: nur AD-Kopie“). Das gilt nur für den Domänencontroller, von dem die Kopie stammt. Eine andere Sicherung, die fehlschlägt oder zu alt ist, bleibt rot.

```powershell
$k = (Get-DUAdBackupCopy)[0].Kopie                                    # neueste Kopie
Get-DUAdBackupItem -Copy $k -Area Objekt -Filter Meier                # vergleichen: Gpo, Dns, Objekt oder Skript
Get-DUAdBackupItem -Copy $k -Area Gpo | Out-GridView -PassThru | Restore-DUAdBackupItem -Copy $k -Area Gpo
```

## Neu in v5.10.0: regelmäßige AD-Kopie ohne Windows-Sicherung

- Menü *Prüfen und Überwachen → AD-Kopie* oder `Ueberwachung\AD-Sicherung.cmd`: legt auf einem Domänencontroller eine Aufgabe an, die alle 7 Tage (einstellbar, höchstens 14) das Active Directory kopiert. Schlägt eine Kopie fehl, folgt am nächsten Tag der nächste Versuch. Aufbewahrt werden die letzten 8 Kopien.
- **Inhalt:** AD-Datenbank, Registrierung und SYSVOL (`ntdsutil`, „Installieren von Medium“), alle Gruppenrichtlinien einzeln, DNS-Zonen als Text, `LIES-MICH.txt` mit der Anleitung zur Wiederherstellung. Die Datenbank wird nach jeder Kopie geprüft.
- **Ziel:** lokaler Ordner auf dem Domänencontroller (wird als `AD-Sicherung$` nur für Administratoren freigegeben) oder eine Freigabe im Netz. Dort braucht das Computerkonto des Domänencontrollers Vollzugriff, in der Freigabe und auf dem Ordner.
- **Vertraulich:** Die Kopie enthält die Kennwort-Hashes der ganzen Domäne. Zugriff bekommen nur SYSTEM und Administratoren. Lässt sich das am Ziel nicht einstellen, bricht der Lauf ab. Virenschutz mit Verhaltenserkennung kann `ntdsutil` melden.
- **Grenzen:** Hilft beim Nachsehen alter Stände, bei gelöschten Gruppenrichtlinien und beim Aufsetzen eines weiteren Domänencontrollers. Fallen **alle** Domänencontroller aus, braucht es eine Abbild- oder Systemstatus-Sicherung.
- Die Prüfung der Datensicherung zeigt die Kopie als eigene Zeile (B11): Rot, wenn die letzte älter als 14 Tage ist oder ihr Ordner fehlt. Ab v5.11 zählt sie als Datensicherung des Domänencontrollers, wenn es keine andere gibt.

```powershell
Set-DUAdBackup -Path D:\AD-Sicherung -Days 7 -Keep 8 -WhatIf   # ohne -WhatIf mit Rückfrage, -Now sofort, -Remove entfernt die Aufgabe
Get-DUAdBackup | Format-List
```

## Neu in v5.9.3: Datensicherung ohne Wochenenden und Feiertage

- Beim **Alter der letzten Sicherung** zählen Samstage, Sonntage und gesetzliche Feiertage nicht mehr mit. Sicherung am Freitagabend, Prüfung am Montagmorgen: Grün. Fehlt eine Sicherung an einem Arbeitstag, bleibt es bei Rot. Eine **fehlgeschlagene** Sicherung ist immer rot, auch am Wochenende.
- Gilt für Windows Server-Sicherung, Veeam, ActiveImage Protector, die Sicherung über den Host, Dateiversionsverlauf und Schattenkopien.
- Vorgabe sind die Feiertage von Nordrhein-Westfalen, dazu Heiligabend und Silvester. Anderes Bundesland: Fenster Datensicherung, Knopf *Feiertage …*, oder `Ueberwachung.cmd`, Auswahl F (Konfiguration `Monitoring.HolidayRegion`). Brückentage und Betriebsferien: `Monitoring.FreeDays`. Abschalten: `Monitoring.BackupSkipFreeDays = $false`.

## Neu in v5.9.2: Sicherung virtueller Server über den Host

- Die **Prüfung der Datensicherung** meldete virtuelle Server rot, wenn sie nur über ihren Host gesichert werden, weil sie allein im Server selbst nach einer Sicherung suchte. Ein Hyper-V-Server kennt den Namen seines Hosts; ohne eigene Sicherung zählt jetzt die Sicherung dort (ActiveImage Protector, Veeam, Windows Server-Sicherung), Zeile „Sicherung über den Host“.
- **Rot** bleibt es, wenn die Sicherung des Hosts fehlt, fehlgeschlagen oder zu alt ist. **Gelb**, wenn der Host nicht geprüft werden kann (nicht in der Domäne, nicht per WinRM erreichbar). **Grün**, wenn ein Ereignis von ActiveImage Protector den Server beim Namen nennt. **Info**, wenn der Host erfolgreich sichert, das Protokoll die enthaltenen Server aber nicht nennt: einmal in der Sicherungskonsole nachsehen.
- **Hyper-V-Host außerhalb der Domäne:** Toolkit-ZIP auf dem Host entpacken und einmal `Ueberwachung\Host-Sicherung.cmd` starten. Der Host meldet seinen Sicherungsstand dann stündlich über den Hyper-V-Datenaustausch an seine Server, ohne Kennwort, Domäne oder Netzwerkfreigabe. Bleibt die Meldung länger als 6 Stunden aus, wird die Zeile gelb.
- **VMware und andere:** Nennt ActiveImage Protector auf einem geprüften Server die VM in seinen Ereignissen, wird das von selbst gefunden. Sonst den Windows-Computer mit der Sicherungssoftware angeben (Fenster Datensicherung, *Sicherungscomputer …*, oder `Ueberwachung.cmd`, Auswahl H; Konfiguration `Monitoring.BackupHost`).
- ActiveImage Protector schreibt Ergebnisse nur ins Windows-Ereignisprotokoll, wenn das in seinen Einstellungen eingeschaltet ist. Sonst steht der Host auf Gelb.

## Neu in v5.9.1: keine Fehlalarme mehr durch eigene PowerShell-Skripte

- **Verdächtige PowerShell-Skripte (L23):** Windows markiert schon einzelne Wörter wie `Properties` als verdächtig und protokollierte darum auch die Prüfungen dieses Toolkits, bei der Loganalyse sogar einmal je gelesenem Ereignis. Das ist abgestellt.
- **Eigene Skripte** zählen nicht mehr als Fund. Entscheidend ist allein die Prüfsumme über den vollständigen Text, nie Name, Pfad, Kommentar oder Konto. Ein einziges geändertes Zeichen macht ein Skript fremd. Auch Skripte früherer Versionen (Toolkit ab 5.7.0, Plus ab 0.38.0) werden erkannt.
- **Skripte von Windows selbst:** Beim Laden von Modulen wie `SmbShare` oder `NetSecurity` erzeugt PowerShell markierte Skripte. Die Loganalyse vergleicht sie auf dem Computer mit den signierten Windows-Modulen.
- Beides bleibt als Hinweis sichtbar: Zeile **L89** (Toolkit) und **L88** (Windows). *Ereignisse anzeigen* listet bei L23 nur noch fremde Skripte, je Skript eine Zeile mit Anzahl und Datei. Gelesen werden bis zu 5000 statt 500 Ereignisse.
- Aufgaben-Skripte von anderen Programmen werden weiter gemeldet und müssen geprüft werden.

## Neu in v5.9.0: Angriffe aus dem Internet und DHCP-Anmeldedaten erkennen

- **Angriffsprüfung:** Hat sich jemand von einer öffentlichen Adresse angemeldet oder es versucht (Anmeldungen, Remotedesktop)? Welche Konten, Administratoren, Dienste, Aufgaben und Programme sind neu? Welche Dienste sind von außen erreichbar, z. B. durch eine Portweiterleitung? Nur lesen. „Nichts gefunden“ gilt nur, soweit das Sicherheitsprotokoll zurückreicht, das Ergebnis nennt den Zeitpunkt.
- **DHCP-Server und DNS:** Trägt der DHCP-Server Namen mit einem Konto im DNS ein, dessen Kennwort geändert wurde, zählt Windows laufend Fehlanmeldungen von `::1` ohne Prozess, das Konto wird gesperrt und Namen im DNS veralten. Die Prüfung findet das (rot) und meldet auch Administratorkonten an dieser Stelle (gelb).
- **Dienstkonto einrichten:** legt auf Wunsch das einfache Konto `svc-dhcp-dns` an und trägt es im DHCP-Server und beim Ausfallpartner ein. Das Kennwort wird ausgewürfelt, nie angezeigt und nirgends gespeichert. Mit Vorschau, Rückfrage und Rückweg.
- **Dienstkonten:** Die AD-Prüfung zeigt Dienste, geplante Aufgaben und IIS auf DCs und Servern, die unter einem Administrator- oder Personenkonto laufen (V0 bis V3). Sie liest nur Kontonamen, nie Kennwörter, und ändert nichts. Auf Clients findet die Geräteprüfung dasselbe (G22). Bekannte Anwendungen (z. B. SQL Server, Entra Connect, Veeam) erscheinen mit dem Konto, das der Hersteller vorsieht (V4); wo es keine geprüfte Herstellerangabe gibt, steht das dabei.
- Angriffs- und DHCP-Prüfung laufen bei jeder **Loganalyse** und beim Neuerfassen der **Sicherheitsampel** mit. Funde stehen bis zu acht Tage als Grund in der Ampel, Computer können dadurch neu rot werden. Einzeln: Menü *Prüfen und Überwachen* bzw. `Ueberwachung\Angriffspruefung.cmd` und `Ueberwachung\DHCP-DNS-Konto.cmd`.
- Einstellungen im Abschnitt `LogAnalysis` (optional): `KnownAddresses` für eigene öffentliche Adressen (Büro, VPN), `Intrusion` und `DhcpDns` zum Abschalten. Auf einem Gateway von WinDomain Toolkit Plus prüft Plus selbst, doppelte Zeilen gibt es nicht.

```powershell
Get-DUIntrusionCheck -ComputerName PC01 -Days 30 | Format-List Ampel, Bereich, Pruefung, Details, Empfehlung
Get-DUDhcpDnsCheck | Format-Table Computer, Ampel, Pruefung, Details -Wrap
Set-DUDhcpDnsAccount -ComputerName SERVER01 -WhatIf      # ohne -WhatIf mit Rückfrage, -Undo nimmt zurück
```

## Neu in v5.8.2: Virenschutz auf Servern erkannt

- **Virenschutz-Produkte** war auf Windows Server immer leer, auch wenn Microsoft Defender lief: Das Toolkit fragte nur das Windows-Sicherheitscenter, das es auf Servern nicht gibt. Jetzt werden Defender über seinen Status bzw. Dienst und andere Produkte (ESET, Sophos, Bitdefender, Kaspersky, Trend Micro, Symantec, Trellix/McAfee, SentinelOne, CrowdStrike, G DATA, Avast, AVG, Avira, WithSecure, Webroot, Panda/WatchGuard, Cylance, Cortex XDR) über ihre Dienste erkannt. Bei unbekannten Produkten steht der Hersteller des Filtertreibers.
- **Sicherheitsampel:** Ausgeschalteter Echtzeitschutz wird jetzt auch auf Clients rot. Bisher zählte der Eintrag „Windows Defender“ im Sicherheitscenter als vorhandener Virenschutz und verdeckte das.
- **SMBv1:** Angezeigt und bewertet wird die wirksame Einstellung. Bisher blieb das Feld leer, wenn in der Registrierung nichts eingetragen war, und ein durch die Windows-Vorgabe aktives SMBv1 wurde nicht gemeldet.
- Statt leerer Zeilen steht „keine Konten“, „nicht installiert“, „entfällt (Domänencontroller ...)“ oder „nicht ermittelbar“ (Kennwort läuft nie ab, Gastkonto, SMBv1, Office, Virenschutz), auch in den Berichten.
- **Geräte-Hygiene G05:** Server mit fremdem Virenschutz gelten nicht mehr als ungeschützt, und Bitdefender wird nicht mehr mit Microsoft Defender verwechselt.

## Neu in v5.8.1: TeamViewer-ID lesen repariert

- `Get-DUTeamViewerId` brach immer mit „Es wurde kein Parameter gefunden, der dem Parameternamen "Targets" entspricht“ ab. Betroffen waren der Menüpunkt *TeamViewer-Sitzung* in der Oberfläche und der Auftrag *TeamViewer-ID lesen* aus WinDomain Toolkit Plus.

## Neu in v5.8.0: Installierte Worker werden bei jedem Scan und Update mitgezogen

- Bei jedem **Scan (Update-Prüfung)** und jeder **Installation** prüft das Toolkit auf jedem erreichten Client, ob dort der Worker dauerhaft installiert ist (geplanter Task *DomainUpdate-Scheduled*). Wenn ja, wird er auf die aktuelle Version gebracht: `Worker.ps1`, `version.txt`, `job-scheduled.json` (Zeitplan-Einstellungen) und der Task. Ist schon alles aktuell, passiert nichts. Im Protokoll steht je Client „Installierter Worker von vX auf vY aktualisiert“; ein Fehler dabei bricht den eigentlichen Lauf nicht ab.
- Ist `Deployment.PackageShare` gesetzt (Verteilung per GPO), veröffentlicht das Toolkit vor dem Lauf das Client-Paket neu, sobald dort ein älterer Worker, ein älterer Installer oder andere Zeitplan-Einstellungen liegen. So fallen die Clients bei der täglichen GPO-Prüfung nicht auf die alte Version zurück. Eine **neuere** Version auf der Freigabe bleibt unverändert.
- Der Client-Installer ersetzt einen installierten Worker nie mehr durch eine **ältere** Version (außer mit `-Force`).
- Abschalten: `Deployment.AutoUpgradeWorker = $false`.

## Neu in v5.7.0: Loganalyse der Arbeitsstationen und Server

- Menü *Prüfen und Überwachen → Loganalyse (Ereignisprotokolle)* bzw. `Ueberwachung\Loganalyse.cmd`: liest die Ereignisprotokolle der angehakten (oder aller) Computer per WinRM und wertet sie nach **festen Regeln L01-L34** aus. Nur lesen, es wird nichts geändert.
- Regeln (alle mit Schwelle Gelb/Rot, Aufschlüsselung und Empfehlung): Datenträger- und NTFS-Fehler, Hardware (WHEA), unerwartetes Ausschalten, Bluescreens, abgestürzte und nicht startende Dienste, Programmabstürze, fehlgeschlagene Windows-Updates, Gruppenrichtlinien, kein Domänencontroller/Vertrauensstellung, Zeitsynchronisation, Kerberos, DNS-Namensauflösung, **Fehlanmeldungen** (mit Konto und Quell-Adresse), Kontosperrungen, gelöschte Protokolle, neue Dienste, Änderungen an Sicherheitsgruppen, neue Konten, **Defender-Funde** und abgeschalteter Echtzeitschutz, verdächtige PowerShell-Skripte, RDP-Anmeldungen, Speicher knapp, TLS-Fehler, SMB1-Zugriffe; auf Domänencontrollern zusätzlich AD-Replikation, SYSVOL/DFSR, DNS-Server und fehlende SYSVOL/NETLOGON-Freigabe.
- Dazu je Computer die **häufigsten Fehler ohne eigene Regel** (L99) und ein Hinweis, wenn ein Protokoll zu klein ist und nicht über den Zeitraum zurückreicht (L90).
- *Ereignisse anzeigen* öffnet die Ereignisse hinter einer Zeile; *Ereignisse suchen* durchsucht beliebige Protokolle nach Text, Ereignis-Id, Quelle und Ebene (`Search-DUEventLog`).
- Das Ergebnis wird unter `Cache\LogAnalysis\letzte-analyse.json` gespeichert (*Letztes Ergebnis anzeigen*, Bericht HTML/CSV). WinDomain Toolkit Plus nutzt dieselben Funktionen für die Aufträge *Loganalyse* und *Ereignisse suchen*.
- Einstellungen im Abschnitt `LogAnalysis` (optional): Zeitraum, Höchstzahl je Regel, Regeln abschalten (`Disabled`), eigene Schwellen (`Thresholds = @{ L15 = @(50, 500) }`).

```powershell
Get-DULogRule | Format-Table Id, Bereich, Pruefung, Gelb, Rot                       # Regelkatalog
Get-DULogAnalysis -ComputerName DC01, PC02 -Days 7 | Where-Object Ampel -ne 'Info'   # auswerten
Search-DUEventLog -ComputerName DC01 -LogName Security -Id 4740 -Hours 48            # gezielt suchen
Search-DUEventLog -ComputerName SRV01 -Rule L06 -Hours 168                           # Ereignisse hinter einer Regel
Export-DULogAnalysisReport -Cached                                                   # Bericht der letzten Analyse
```

## Neu in v5.6.0: Selbstaktualisierung aus GitHub (Abfrage, Genehmigung, Installation)

- Die Oberfläche sieht **beim Start höchstens einmal täglich** unter [Releases](https://github.com/HMS260165/windomain-toolkit/releases) nach, ob es eine neuere Version gibt. Wenn ja, zeigt sie Version, Datum und die **Release-Notes aller neueren Versionen** an. Installiert wird **nur nach Genehmigung** (*Genehmigen und installieren*); *Später* fragt beim nächsten Mal wieder, *Diese Version überspringen* fragt erst bei der nächsten Version wieder.
- Von Hand: Menü *Hilfe → Nach neuer Version suchen (GitHub)* oder `Tool-Aktualisieren.cmd` im Hauptordner (S = suchen, I = installieren mit Vorschau und J/N, R = rückgängig).
- Sicherheit: nur Releases des eigenen Repositorys, keine Entwürfe/Vorabversionen; das ZIP muss zur `.sha512` des Releases passen (ohne Prüfsumme keine Installation), Modul-GUID, Ausgabe (Toolkit/Lokal) und Versionsnummer im ZIP werden geprüft.
- **Konfiguration und Daten werden nie überschrieben oder gelöscht**: `DomainUpdate\Config\` (eigene Konfiguration, Freigaben, Sperrliste, Zugangsdaten, Sicherungen), Cache, Reports und Logs bleiben unverändert; ausgetauscht werden nur Programmdateien. Vorher werden alle geänderten Dateien nach `DomainUpdate\Config\Backup\Programm_<Zeit>_v<alt>` gesichert; schlägt eine Datei fehl, wird automatisch zurückgesichert. *Hilfe → Letzte Aktualisierung rückgängig machen* (`Restore-DUSelfUpdate`) stellt die vorige Version wieder her.
- Danach startet die Oberfläche neu, die Migration der neuen Version läuft wie gewohnt. Hat sich der Worker geändert und wird er per GPO verteilt (`Deployment.PackageShare`), bietet das Tool an, das Client-Paket neu zu veröffentlichen.
- Einstellungen (Abschnitt `SelfUpdate`, fehlt er, gelten die Standardwerte): `Mode = 'Ask'` (fragen) / `'Notify'` (nur Hinweis im Protokoll) / `'Off'`, `IntervalHours = 24`, `IncludePrerelease`, `Proxy`. Protokoll: `DomainUpdate\Config\Backup\selbstupdate.log`.

```powershell
Get-DUSelfUpdate | Format-List Installed, Latest, UpdateAvailable, Url   # nur nachsehen
Install-DUSelfUpdate -WhatIf                                              # Vorschau: welche Dateien
Install-DUSelfUpdate -Confirm:$false                                      # installieren
Restore-DUSelfUpdate                                                      # letzte Aktualisierung zurück
```

## Neu in v5.5.0: Datensicherung mit Actiphy ActiveImage Protector

- Die **Prüfung der Datensicherung** (Menü *Überwachung → Datensicherung*, `Get-DUBackupHealth`) erkennt jetzt **Actiphy ActiveImage Protector** (z. B. AIP 2022 Virtual Edition / MSP): installiertes Produkt mit Version, Dienst *ActiveImage Protector Service* und die Aufgabenergebnisse der letzten 31 Tage aus dem Ereignisprotokoll (Anwendung bzw. eigene Actiphy-Protokolle).
- Bewertung (Prüfung **B09**): Rot, wenn der Dienst nicht läuft, der letzte Lauf fehlgeschlagen ist oder die letzte erfolgreiche Sicherung älter als `BackupMaxHours` ist; Gelb bei Warnung oder wenn kein Ergebnis im Ereignisprotokoll steht (dann im AIP-Aufgabenprotokoll prüfen); sonst Grün. Die DC-Prüfung „Sicherungssoftware auf den DCs“ kennt AIP ebenfalls.
- Gilt auch für das Lokal-Update-Tool und für WinDomain Toolkit Plus (Auftrag „Datensicherung prüfen“), sobald dort diese Toolkit-Version liegt.

## Neu in v5.4.0: Netzwerkplan auch im Lokal-Update-Tool

- **Lokal-Update-Tool 1.2.0** hat jetzt das Menü *Netzwerk → Netzwerk scannen und grafisch anzeigen (Netzwerkplan)* und die Startdatei `Netzwerk\Netzwerkplan.cmd`. Gescannt werden die Netze dieses Computers (Ping, Namen, MAC-Hersteller, offene Standard-Ports, SNMP nur lesend); angezeigt wie im Toolkit: Internet › Router › Netz › Geräte nach Art, neue/unbekannte Geräte markiert, Erreichbarkeit live, Export HTML/PDF. Der eigene PC ist als *dieser PC* gekennzeichnet; Klick darauf öffnet seine Systemdetails.
- `Get-DUDomainDoc -NetworkOnly`: nur Netze, Gateways und Netzwerkscan, ohne Active Directory (im Lokal-Update-Tool automatisch, dort standardmäßig nur die eigenen Netze).
- **Korrektur (beide Editionen):** Die Änderungsliste des Scans wurde verschachtelt gespeichert. Dadurch zeigte der Netzwerkplan neue Geräte als *unbekannt* statt *neu* und fasste nicht mehr erreichbare Geräte zu einer einzigen Kachel zusammen. Vorhandene Erfassungen werden beim Lesen korrigiert.
- Benachrichtigungen über Netzwerk-Änderungen tragen den Produktnamen statt *DomainUpdate*.

## Neu in v5.3.1: richtiger Fortschritt bei großen Updates

- **Download und Installation zeigen echte Prozente.** Der Worker (3.7.0) lädt und installiert Windows-Updates jetzt asynchron und fragt den Fortschritt direkt bei Windows Update ab: *lädt herunter 37 % (300/812 MB)*, *installiert 45 %*. Klappt das auf einem System nicht, arbeitet er wie bisher synchron weiter (Hinweis im `worker.log`).
- **Keine unsinnige Downloadgröße mehr.** Bei kumulativen Updates meldet Windows als Höchstgröße die Summe aller Express-Varianten (z. B. 92 832 MB). Diese Zahl wird nicht mehr angezeigt; ohne echte Größe steht nur noch *x MB geladen* da.
- **Tabelle *Ausstehende Updates* bleibt nicht mehr auf „sucht Updates …“ stehen.** Zwischenstände werden während des ganzen Laufs ersetzt (suchen → herunterladen → installieren → Ergebnis). Arbeitet Windows nachweislich (TiWorker), heißt es *dauert* statt *hängt?*.
- Beim Start zeigte das Log kurz den Stand des vorherigen Laufs (*[100%] fertig*). Ein alter Status wird jetzt als *startet …* angezeigt.
- Die Lokal-Edition (Lokal-Update-Tool 1.1.1) enthält dieselben Korrekturen.

## Neu in v5.3.0: Sicherheitsvorgaben bleiben editierbar und lassen sich erneut setzen

- **Sicherheitsvorlagen** (Defender, Microsoft 365 Apps, Edge, Chrome) per GPO und lokal: Ihre Werte werden gespeichert (`Config\Sicherheitswerte.json`) und sind Maßstab für Prüfung und erneutes Setzen. Vorher galten nach dem Setzen wieder die Empfehlungen: eigene Werte erschienen als *abweichend*, der Vorschlag setzte sie auf die Empfehlung zurück, und bereits gesetzte Einstellungen ließen sich in der Oberfläche nicht mehr öffnen.
- Neue Aktionen: *Markierte bearbeiten / erneut setzen*, *Alle bearbeiten / erneut setzen*, *Markierte: eigenen Wert entfernen*, *Eigene Werte anzeigen*; im Vorschlagsfenster Spalte *Quelle* und Knopf *Nur Werte merken*. Einstellungen mit eigenem Wert bleiben auch in einer niedrigeren Ebene sichtbar.
- **Kennwortrichtlinie** (Domäne und lokal): Profil und Werte werden beim Setzen gemerkt; beim nächsten Öffnen sind sie Maßstab und Vorbelegung (*G = Ihre gespeicherten Werte*, Knopf *Meine gespeicherten Werte*).
- Befehle: `Get-DUSecurityValue`, `Set-DUSecurityValue`, `Get-DUPasswordSaved`; `Set-DUGpoBaseline`/`Set-DULocalBaseline -Force` (erneut setzen) und `-NoSave`.
- Korrektur: Einstellungen, deren Wertname selbst ein Pfad ist (DEF38 *Remotedesktop mstsc.exe zulassen*), werden jetzt unter dem richtigen Schlüssel gesetzt.
- Update: bestehende Konfiguration und Daten bleiben unverändert; die neue Datei entsteht erst beim ersten Setzen bzw. Merken.

## Korrektur v5.1.3: Server-Cache lädt keine UUP-Teile mehr (403), Protokoll ohne Doppelzeilen

- **Server-Cache:** Neue kumulative Updates und Funktionsupdates für Windows 11 kommen als UUP-Pakete mit Tausenden Teilen (Dateiname = GUID). Deren Download-Links sind zeitlich signiert und an den anfragenden Client gebunden, der Server bekommt nur „403 Unzulässig“. Der Cache lädt jetzt nur noch klassische Update-Dateien (.cab, .msu, .psf, .exe …) und meldet die UUP-Teile in einer Zeile; diese lädt jeder Client selbst (Übermittlungsoptimierung). Gleiche Dateien unter verschiedenen Links werden nur einmal geladen. Nach 5 Ablehnungen (403) hintereinander bricht der Cache ab, statt jede Datei einzeln zu versuchen.
- **Protokoll:** Seit 5.1.2 erschien jede Zeile im Protokollfenster doppelt. Behoben.

## Korrektur v5.1.2: Oberfläche friert beim Scan nicht mehr ein

Beim Scan mehrerer Computer konnte die Oberfläche stehen bleiben: Alle Zeilen zeigten „Läuft … / gestartet …“, aber es kamen keine Meldungen und keine Laufzeit. Der Lauf teilte sich den Prozess und die Zeitgeber mit der Oberfläche; ein Ergebnisfenster (z. B. Clientprüfung oder „Worker verteilen“) aus einem Zeitgeber-Ereignis hielt die Laufanzeige an.

- **Eigener Hintergrundprozess:** Scan, Installation, Worker verteilen und die anderen Läufe starten jetzt als eigener, unsichtbarer `powershell.exe`-Prozess. Die Oberfläche liest nur dessen Protokoll und bleibt bedienbar: Menüs, Detailfenster, Prüfungen und Berichte gehen auch während eines Scans.
- **Sichtbar, dass es läuft:** drehendes Symbol in der Statusleiste, Laufzeit („läuft 02:15“), „letzte Meldung vor …“ und der Fortschrittsbalken (fertige Rechner / alle).
- **Abbrechen** beendet den Hintergrundprozess sofort (auf Wunsch auch den Worker auf den Zielrechnern).
- Ergebnisfenster öffnen sich erst nach dem Zeitgeber-Ereignis; das Protokollfenster behält die letzten 4.000–5.000 Zeilen.

## Neu in v5.1.1: Kein Neustart während einer Installation

Vorher konnte ein Neustart oder ein Herunterfahren eine laufende Installation unterbrechen: Der sofortige Befehl ließ beschäftigte Rechner nur aus, der geplante Neustart startete nach 60 Minuten Wartezeit trotzdem, und der Neustart direkt nach den Updates (auch beim zeitgesteuerten Wochenlauf und nach Wake-on-LAN) prüfte gar nicht.

Jetzt läuft **jeder** Neustart und jedes Herunterfahren, das das Toolkit auslöst, über ein Schutzskript auf dem Ziel (`Reboot.ps1`, als SYSTEM-Aufgabe):

1. **Prüfen:** Läuft der DomainUpdate-Worker, installiert Windows Update, läuft eine MSI-Installation, wusa, winget, Chocolatey, ein Funktionsupdate (SetupHost) oder arbeitet TiWorker (CPU-Last, nicht nur vorhanden)?
2. **Warten und melden:** Wenn ja, wartet der Neustart, **bis die Installation durch ist**. Gemeldet wird das im Protokoll und in der Spalte „Neustart“ („WARTET auf Installation (…)“), unter *Geplante Neustarts anzeigen* („wartet auf Installation“) und einmal als Hinweis an angemeldete Benutzer. In `reboot.log` auf dem Ziel steht jeder Schritt.
3. **Neu starten:** Danach mit der eingestellten Vorwarnung. Startet **während der Vorwarnzeit** eine Installation, wird der Countdown angehalten (`shutdown /a`) und nach deren Ende neu ausgelöst.
4. **Abbrechen:** jederzeit mit *Computer › Neustart / Herunterfahren › Geplante oder wartende Neustarts abbrechen*, `Neustart\Neustart-Anzeigen.cmd` bzw. `Clear-DURebootSchedule`.

Optional eine Höchstwartezeit: `Reboot.MaxBusyWaitMinutes` (Standard `0` = warten, bis die Installation durch ist; z. B. `120` = höchstens zwei Stunden, danach entfällt der Neustart mit Eintrag im Protokoll). `-Force` bzw. `5!` in der GUI startet weiterhin sofort ohne Prüfung.

Für den zeitgesteuerten Wochenlauf (Worker 3.6.1) wird das Schutzskript mit dem Job verteilt: nach dem Update einmal *Worker verteilen* bzw. den Zeitplan neu verteilen. Bis dahin verhält sich ein Client dort wie bisher.

## Neu in v5.1.0: Funktionsupdates und große Versionssprünge genehmigen

Windows-Funktionsupdates wie **Windows 11, Version 26H2** und **neue Hauptversionen** von Programmen (z. B. 7-Zip 24 auf 25, Notepad++ 8 auf 9) werden nur noch nach Freigabe installiert. Bisher wurden Funktionsupdates über den Titelfilter komplett ausgefiltert und große winget-Sprünge ohne Rückfrage installiert.

**Freigabeliste** (Menü *Updates und Software › Freigaben …*, `Updates\Freigaben.cmd`, `Set-DUApproval`): Jeder Eintrag hat einen Status.

| Status | Wirkung |
|---|---|
| Genehmigt | wird beim nächsten Lauf installiert, optional erst *ab* einem Datum |
| Zurückgestellt | wartet bis zu einem Datum und gilt danach automatisch als genehmigt (ohne Datum: bis Sie genehmigen) |
| Gesperrt | wird nie installiert, hat Vorrang vor jeder Genehmigung |

Jede Freigabe gilt für alle Computer, für bestimmte **Ringe** (z. B. erst *Pilot*, eine Woche später alle) oder für einzelne Computer. Beispiele:

```powershell
Set-DUApproval -Type FeatureUpdate -Version 26H2 -Status Genehmigt -Ring Pilot
Set-DUApproval -Type FeatureUpdate -Version 26H2 -Status Zurückgestellt -From 15.01.2027
Set-DUApproval -Type Winget -Id 7zip.7zip -Version 25 -Status Genehmigt
Set-DUApproval -Type Winget -Id 'Adobe.Acrobat*' -Version * -Status Gesperrt -Reason 'Fachverfahren testen'
```

**Windows-Funktionsupdates (Zielversion):** Der Worker (ab 3.6.0) setzt auf jeder Arbeitsstation die Microsoft-Richtlinie *Zielversion für Funktionsupdates auswählen* (`TargetReleaseVersion`, `ProductVersion`, `TargetReleaseVersionInfo` unter `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`, siehe [Microsoft Learn](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-update#targetreleaseversion)). Ohne Freigabe ist das die aktuelle Version des PCs: Er bleibt darauf, auch wenn Windows Update im Hintergrund selbst sucht. Mit Freigabe wird die Zielversion auf die freigegebene Version angehoben, danach bietet Windows Update das Funktionsupdate an und der Worker installiert es im selben Lauf (Neustart gemäß Laufeinstellung). Nie zurück: eine niedrigere freigegebene Version wird ignoriert. Server sind nicht betroffen. Abschalten mit `FeatureUpdates.Manage = $false`; dann setzt das Tool keine Richtlinie, installiert Funktionsupdates aber trotzdem nur mit Freigabe.

Weil die Zielversion die neue Version zurückhält, erscheint sie meist nicht als Anfrage. Tragen Sie sie im Fenster *Freigaben* mit **Genehmigen …** (ohne markierte Zeile) selbst ein; Vorschläge für das Versionsfeld werden angezeigt. Für 25H2-Rechner kommt 26H2 als kleines Aktivierungspaket ([KB5121794](https://support.microsoft.com/help/5121794)), ältere Versionen brauchen das volle Upgrade (mehrere GB, der Server-Cache hilft). Versionen und Supportende: [Windows 11 release information](https://learn.microsoft.com/windows/release-health/windows11-release-information) (Knopf *Microsoft-Versionsinfo*). Wichtig: Eine gehaltene Version bekommt nach dem Supportende keine Sicherheitsupdates mehr.

**Windows-Version je Computer** (Knopf im Fenster, `Get-DUWindowsVersionStatus`): aktuelle Version, Zielversion und Status („Version wird gehalten“ bzw. „Upgrade auf … freigegeben“) aus dem letzten Lauf.

**winget-Hauptversionen:** Steigt die erste Zahl der Version (24.09 auf 25.01), steht das Paket mit „Freigabe nötig: Hauptversion 24 -> 25“ im Ergebnis und als Anfrage im Fenster *Freigaben*. Ausgenommen sind Programme, die ständig die Hauptversion wechseln (`Winget.MajorUpgradeExemptIds`: Chrome, Edge, Firefox, Brave, Opera, Vivaldi, Thunderbird, VC-Redist, .NET, Windows App Runtime). Ganz abschalten: `Winget.MajorUpgradeApproval = $false`.

**Bestehende Installationen:** Ihre Konfiguration bleibt unverändert, die neuen Einstellungen `FeatureUpdates`, `Winget.MajorUpgradeApproval` und `Winget.MajorUpgradeExemptIds` gelten mit ihren Standardwerten. `Config\Approvals.json` entsteht beim ersten Eintrag; vor jeder Änderung wird sie nach `Config\Backup\` gesichert. Geplante Worker (per GPO oder *Worker verteilen*) erhalten die Freigaben erst nach erneutem Verteilen bzw. Veröffentlichen; Push-Läufe und Ringe immer sofort. Eine Zielversion, die über eine eigene Gruppenrichtlinie gesetzt ist, überschreibt die des Tools beim nächsten `gpupdate` (Hinweis im `worker.log`).

## Korrektur v5.0.5: ZIP-Pakete als SYSTEM, Server-Cache auf deutschem Windows

- **winget-Pakete im ZIP-Format** (z. B. TeamViewer Host) scheiterten als SYSTEM mit „Failed to extract the contents of the archive“ (`0x8A15005C`). Das ist ein bekanntes winget-Problem mit dem Windows-Shell-Entpacker im SYSTEM-Kontext. Der Worker (v3.5.1) stellt winget im SYSTEM-Profil auf `installBehavior.archiveExtractionMethod = "tar"` um (laut [winget-Einstellungen](https://github.com/microsoft/winget-cli/blob/master/doc/Settings.md), `tar.exe` ist in Windows enthalten). Er macht das vorbeugend vor jeder Installation und, falls der Fehler trotzdem auftritt, mit sofortiger Wiederholung. Übrige winget-Einstellungen bleiben erhalten.
- **Server-Cache:** Die Rechte wurden mit englischen Kontonamen gesetzt (`BUILTIN\Administrators`, `Domain Computers`, `Everyone`), die es auf deutschem Windows nicht gibt („Identitätsverweise konnten nicht übersetzt werden“). Jetzt setzt das Tool sie sprachunabhängig per SID. Die erkannte Systemsprache und die daraus folgenden Kontonamen stehen im Log, z. B. *Systemsprache de-DE … VORDEFINIERT\Administratoren*.
- **Server-Cache:** „Parameter Name ist NULL oder leer“ ist behoben. Bei einer Freigabe der Form `\\SERVER\Freigabe` lieferte `Split-Path -Leaf` einen leeren Namen, deshalb wurde die Freigabe nie angelegt.

## Neu in v5.0.4: Zuverlässige Installation auf den Clients

**Warum Installationen bisher oft nicht ankamen:** Vor der Installation wurde jeder Rechner, auf dem gerade irgendeine Installation lief, komplett ausgelassen. Direkt nach einem Scan läuft unter Windows 11 fast immer kurz der Windows-Modulinstaller (TiWorker) oder ein Defender-Update, deshalb hieß es dann bei allen Zeilen „ausgelassen (Installation lief)“. Das ist behoben:

- **Warten statt auslassen:** bis zu 5 Minuten (`Execution.BusyWaitMinutes`), alle 30 s neu prüfen. TiWorker/DISM sind nur noch Hinweise. Bleibt ein Rechner beschäftigt, steht der Grund in der Ergebniszeile.
- **Windows Update** wartet, solange der Windows-Installer beschäftigt ist (max. 15 Minuten), und wiederholt bei `0x80240009`/`0x80240016` (andere Installation aktiv) bis zu dreimal. Bekannte Fehlercodes bekommen einen Klartext.
- **winget (Worker v3.5.0):** jedes Paket mit Zeitlimit (`Winget.TimeoutMinutes`, Standard 30, hängende Installer werden beendet) und Wiederholung bei vorübergehenden Fehlern (`Winget.Retries`, Standard 2: andere Installation läuft, Download, Quelle). Defekte winget-Quellen werden automatisch zurückgesetzt. „Bereits installiert“, „kein Update anwendbar“ und „Neustart nötig“ zählen nicht mehr als Fehler. Fehler stehen mit Code und Klartext im Ergebnis, die letzten Zeilen der winget-Ausgabe im `worker.log`. Startet winget im SYSTEM-Kontext nicht (z. B. `0xC0000135`), nimmt der Worker die nächste installierte Version. Scheitert die winget-Suche, meldet der Lauf das, statt still „0 Updates“ zu zeigen. Software, die schon installiert und aktuell ist, erscheint als erfolgreich.
- **Worker verteilen:** automatische Wiederholung bei vorübergehenden Fehlern (`Execution.InstallRetries`, Standard 2, Wartezeit `Execution.RetryDelaySeconds` verdoppelt sich). Je Rechner gibt es eine konkrete Abhilfe (Zugriff verweigert, Kerberos, WinRM aus, Firewall, DNS …). Am Client prüft der Installer vorab Adminrechte, Aufgabenplanung (startet sie bei Bedarf) und Speicherplatz. Er schreibt die Dateien sicher (erst temporär, dann ersetzen), vergleicht den Inhalt statt nur der Versionsnummer (beschädigte Worker werden repariert), aktiviert deaktivierte Tasks wieder und protokolliert immer in `C:\ProgramData\DomainUpdate-Setup\install.log`.
- **Neu: Clientprüfung** (*Einrichtung › Worker › Clients prüfen und reparieren*, `Einrichtung\Client-Pruefung.cmd`, `Test-DUClientReadiness`): prüft je Rechner genau den Weg, den Updates und Software nehmen: DNS/Ping/WinRM, Adminrechte, PowerShell-Sprachmodus, Ausführungsrichtlinie per GPO, Aufgabenplanung, eine **Testaufgabe als SYSTEM**, winget als SYSTEM, Lesezugriff auf Server-Cache und Client-Paket, Uhrzeitabweichung (Kerberos), freien Speicher, Worker und Task, hängende Läufe. Das Ergebnis steht als Tabelle mit Ampel und Abhilfe. **Reparieren** (`Repair-DUClient`) startet die Aufgabenplanung, synchronisiert die Uhrzeit, beendet hängende Läufe, setzt die winget-Quellen zurück und installiert den Worker neu. Danach wird automatisch neu geprüft.
- **Neu: Worker per Gruppenrichtlinie verteilen**, ohne WinRM und täglich selbstheilend (siehe *Worker verteilen › Weg C*).
- Ein Push-Lauf, der weit über dem Zeitlimit hängt, blockiert den Rechner nicht mehr dauerhaft. Das vorherige `worker.log` bleibt als `worker.prev.log` erhalten.
- Neue Einstellungen gelten mit ihren Standardwerten, auch ohne Eintrag in der Konfiguration. Bestehende Konfigurationen werden nicht verändert.

## Neu in v5.0.3: Remotedesktop, Überwachter Ordnerzugriff, Netzwerkplan im Bericht, Schalter Auto-Erreichbarkeit

- **Fernzugriff › RDP** startet `mstsc.exe` jetzt mit einer eigenen Verbindungsdatei je Rechner unter `%LOCALAPPDATA%\DomainUpdate\Rdp\` statt mit `Default.rdp` in „Dokumente“. Damit meldet der Überwachte Ordnerzugriff (Defender) keine Blockierung mehr. Anpassungen wie Auflösung oder Laufwerke speichert mstsc in dieser Datei.
- **Sicherheitsvorlagen Defender:** neu **DEF37** (Liste zulässiger Apps für den Überwachten Ordnerzugriff einschalten) und **DEF38** (`C:\Windows\System32\mstsc.exe` zulassen). Beide gehören zur Ebene *Streng*, zusammen mit DEF36, und lassen sich in der Vorschlagsliste auch einzeln anhaken. Doku: [Überwachten Ordnerzugriff anpassen](https://learn.microsoft.com/en-us/defender-endpoint/customize-controlled-folders).
- **Dokumentation Netzwerk & Domäne:** Der grafische Netzwerkplan steht jetzt direkt nach der Übersicht auf einer eigenen Seite und nicht mehr am Ende hinter Benutzern, Gruppen und Zertifikaten. Er zeigt die Gruppen Server, Arbeitsplätze, Drucker, Netzwerk, WLAN, NAS und Sonstige. Fehlt ein Netzwerkscan oder schlägt der Plan fehl, steht das im Bericht, statt dass der Abschnitt stillschweigend fehlt.
- **Schalter „Auto-Erreichbarkeit“ I/O in der Fußzeile:** schaltet die Prüfung der Erreichbarkeit alle 5 Minuten ein oder aus. Er ist mit dem Menüpunkt *Computer › Erreichbarkeit alle 5 Minuten prüfen* verbunden, beide zeigen immer denselben Zustand.
- **Tipp:** Vor dem Blockiermodus den Überwachten Ordnerzugriff erst im Überwachungsmodus (Wert 2) laufen lassen und in der Ereignisanzeige (Ereignis 1124) sehen, welche Programme betroffen wären. Diese Programme gezielt zulassen.

## Neu in v5.0.2: SBOM nach Prüfbericht verbessert

- **Eindeutige Kennung je Komponente:** Jede Datei des Pakets hat jetzt eine PURL (`pkg:github/hms260165/windomain-toolkit@v5.0.2#Pfad`), die Plattform eine CPE (Windows 11 24H2, Windows Server 2025, Windows PowerShell 5.1, .NET Framework 4.8.1). So ist ein Schwachstellenabgleich möglich.
- **Plattform statt Einzelfunktionen:** Windows Update Agent, WinRM, Aufgabenplanung, BITS, LAPS, winget (App Installer) und RSAT sind Bestandteile von Windows. Sie stehen deshalb nicht mehr als einzelne Komponenten mit ungenauer Version in der SBOM, sondern unter dem jeweiligen Betriebssystem, mit genauer Version, Lizenzangabe und `scope: excluded` (nicht im Lieferumfang).
- **Optionale Fremdwerkzeuge** wie Chocolatey und Dell Command | Update liefert das Toolkit nicht mit; sie werden nur genutzt, wenn sie bereits installiert sind, und stehen deshalb nicht in der SBOM.

## Neu in v5.0.1: Besserer Update-Status, Abbrechen, SBOM

- **Live-Status je Rechner und Paket:** Die Tabelle zeigt „sucht Updates …“, „lädt herunter 45 % (1530/3400 MB)“, „installiert … (12 min)“ und das Ergebnis. Im Log steht jede Minute ein Lebenszeichen mit aktiven Installern (z. B. TiWorker, msiexec, winget) und der Zeit seit der letzten Änderung.
- **Hänger-Hinweis:** Ändert sich der Status länger als `Execution.StallMinutes` (Standard 10 min), erscheint ein Hinweis mit Ursache: Worker-Task läuft nicht mehr, anderer Installer aktiv, Windows installiert noch (große kumulative Updates brauchen oft 20–60 min), Neustart steht aus oder Ziel antwortet nicht.
- **Schneller Fehler:** Beendet sich der Worker-Task ohne Ergebnis, meldet der Lauf das nach etwa 30 Sekunden mit Code und letzter Zeile aus `worker.log`, statt bis zur Zeitüberschreitung zu warten.
- **Statusleiste:** Laufzeit und „letzte Meldung vor …“ werden immer angezeigt; ein Anzeigefehler kann den Lauf nicht mehr „einfrieren“.
- **Abbrechen:** fragt, ob auch auf den Zielrechnern abgebrochen werden soll (Worker-Task und winget stoppen, `Stop-DUWorkerRun`). Eine laufende Windows-Update-Installation führt Windows selbst sicher zu Ende.
- **Server-Cache:** große Downloads zeigen alle 15 s den Fortschritt.
- **SBOM:** Jedes Release enthält eine Software-Stückliste im Format CycloneDX 1.6 (CRA, BSI TR-03183-2) mit SHA-512 aller Dateien. Selbst erzeugen: `Tools\SBOM-Erstellen.cmd`.

## Neu in v5.0: WinDomain Toolkit

- Neuer Name **WinDomain Toolkit**, veröffentlicht unter MIT-Lizenz auf GitHub. Intern (Modul, Ordner `C:\DomainUpdate`, Aufgaben, GPOs, Konfiguration) bleibt alles beim Alten – ein Update ersetzt nur die Programmdateien, die eigene Konfiguration bleibt.
- *Hilfe › Über WinDomain Toolkit …* zeigt Version, Autor, Kontakt und Links.
- Alle Beispiele in Anleitung und Hilfetexten verwenden neutrale Namen (`contoso.local`, `SERVER01`, `PC01`, `192.168.1.x`).

## Menüs ab v4.9 – nach Themen und Aufgaben

| Menü | Inhalt | CMD-Ordner |
|---|---|---|
| Datei | Konfiguration, Reports, Beenden | – |
| Computer | hinzufügen, Erreichbarkeit, Neustart/Herunterfahren, Aufwecken (WoL), Systemdetails und Inventar | `Neustart\`, `Dokumentation\` |
| Updates und Software | offene Updates nach Dringlichkeit (KEV/EPSS), Verlauf, sperren/deinstallieren, Reparatur, Software, Treiber/BIOS, KEV-Katalog | `Updates\`, `Software\` |
| Benutzer | Benutzer und Gruppen (auch löschen), inaktive Konten, persönliche Laufwerke, Ordnerumleitung | `Benutzer\` |
| Richtlinien | GPOs, Kennwort, Laufwerke, Druckerzuweisungen, Sicherheitsvorlagen, GPO-Sicherungen | `Richtlinien\` |
| Drucker | verwalten, Bericht, Druckerhygiene | `Drucker\` |
| Netzwerk | Netzwerkplan, Netzwerk & Domäne erfassen/Doku, Netzwerkgeräte und Fernwartung, MAC-Herstellerliste | `Dokumentation\`, `Geraete-Hygiene\Netzwerkgeraete-Pruefung.cmd` |
| Prüfen und Überwachen | Active Directory, Arbeitsstationen und Server, Sicherheitsampel, Loganalyse, Angriffsprüfung, DHCP-Server und DNS, Freigaben, Zertifikate, Datensicherung, Monatsbericht | `AD-Hygiene\`, `Geraete-Hygiene\`, `Ueberwachung\` |
| Sicherheit | LAPS (WS_Admin), gMSA, Skripte signieren, WinRM über HTTPS | `Einrichtung\`, `Geraete-Hygiene\LAPS-Einrichten.cmd` |
| Einrichtung | Worker, WinRM, Server-Cache, RSAT, Rechner außerhalb der Domäne, Notfall-Einrichtung | `Einrichtung\`, `Tools\` |
| Hilfe | Anleitung, „Wo finde ich was?“ | – |

Die CMD-Ordner bleiben bewusst unverändert: Verknüpfungen und geplante Aufgaben, die auf sie zeigen, funktionieren weiter, und beim Entpacken eines Updates entstehen keine doppelten Ordner. Die Funktionen sind dieselben wie vorher, nur übersichtlicher einsortiert (Untermenüs).

## Korrektur v4.8.2: Zertifikatsprüfung – woher die Systeme kommen

Das Zertifikatsfenster prüft automatisch: **alle aktiven Server aus dem AD** (Computerzertifikate per WinRM), **alle Geräte mit HTTPS-Weboberfläche aus dem letzten Netzwerkscan** (Netzwerk & Domäne – keine Netzwerkgeräte-Prüfung mehr nötig) und die Adressen aus **Monitoring.Urls**. Monitoring.Urls ist im Fenster sichtbar und über *Adressen (Monitoring.Urls) …* bearbeitbar (bzw. `Ueberwachung.cmd`, Option A): Es wird nur diese eine Zeile der Konfiguration geändert, vorher Sicherung nach `Config\Backup\`, danach Prüfung, ob die Datei gültig ist (`Set-DUMonitorUrl`, allgemein `Set-DUConfigValue`). Übersichtszeilen zeigen je Quelle, was geprüft wurde bzw. warum nicht (z. B. Server nicht erreichbar, noch kein Netzwerkscan, alle gültig und ausgeblendet).

## Korrektur v4.8.1: Netzwerkplan – „bekannt“ bleibt jetzt erhalten, Gruppen

- **Fehler behoben:** Unter Windows PowerShell 5.1 wurde die Liste der bekannten Geräte (`Cache\Domain\known-devices.json`) falsch gelesen. Dadurch gingen Freigaben verloren, und beim nächsten Scan erschienen alle Geräte wieder als „neu/unbekannt“. Die Liste wird beim ersten Start automatisch bereinigt (Sicherung `known-devices.<Zeit>.bak`), vorhandene Freigaben und Notizen bleiben erhalten. Ein freigegebenes Gerät ist sofort grün, nicht erst nach dem nächsten Scan.
- **Gruppen:** Server/DCs (auch iDRAC/iLO), Arbeitsplätze, Drucker (u. a. Kyocera, Brother, HP, Canon, Ricoh – auch am Namen wie KM…/BRN… erkannt), Switches/Router/Firewall (z. B. TP-Link TL-SG…), WLAN-Access-Points (z. B. EAP…, UniFi), NAS/Speicher, Sonstige. Neue und unbekannte Geräte bleiben in ihrer Gruppe und tragen ein Warnsymbol; *nur neue/unbekannte* filtert sie.

## Neu in v4.8: Inaktive Konten, Freigaben-Rechte, monatlicher Sicherheitsbericht

**Inaktive Konten – nur Vorschlag** (Menü *Benutzer → Inaktive Konten* bzw. `Benutzer\Inaktive-Konten.cmd`, `Get-DUInactiveAccount`): Benutzer und Computer ohne Anmeldung seit `AdHealth.StaleDays` (Standard 90 Tage; bei Computern zählt auch der automatische Kennwortwechsel). **DomainUpdate deaktiviert nie selbstständig.** Die Liste zeigt je Konto *Deaktivieren* oder *Prüfen* (Dienst-/System-/SPN-Konten wie SM_*, spfarm, Admin-Konten, Cluster-Objekte, Server). Eingebaute Konten (Administrator, Gast, krbtgt), kritische Systemobjekte und Domänencontroller erscheinen gar nicht. Deaktiviert wird nur, was Sie markieren, nach Rückfrage (bei *Prüfen*-Konten eine zweite), mit Sicherung, Vermerk in der Beschreibung und optional Verschieben nach `AdHealth.DisabledOu`. *Von DomainUpdate deaktivierte anzeigen* → *reaktivieren* (auf Wunsch zurück in die alte OU). Auch die AD-Hygiene (K1/K2) öffnet jetzt diese Liste statt pauschal zu deaktivieren.

**Freigaben-Rechte** (Menü *Prüfen und Überwachen → Freigaben-Rechte* bzw. `Ueberwachung\Freigaben-Pruefung.cmd`, `Get-DUShareAccess`): alle Server per WinRM, Freigabe- und NTFS-Rechte am Stamm jeder Freigabe zusammen (= wirksames Recht). Rot = *Jeder*, *Anonym* oder *Gäste* können ändern/löschen; Gelb = alle Domänenbenutzer können ändern/löschen oder breite Gruppen haben Vollzugriff; Info = Freigaberecht *Jeder: Vollzugriff*, zugriffsbasierte Aufzählung aus. SYSVOL/NETLOGON und „Ordner anlegen“ am Basisordner-Stamm gelten als in Ordnung. Nur lesen – je Fund ein **fertiges Skript** (sichert zuerst die Rechte mit `icacls /save`, Änderungen auskommentiert zum Anpassen). Gewollte Austausch-Freigaben: `AdHealth.ShareExclude`.

**Monatlicher Sicherheitsbericht** (Menü *Prüfen und Überwachen* bzw. `Ueberwachung\Sicherheitsbericht.cmd`, `Export-DUMonthlySecurityReport`): Zusammenfassung Rot/Gelb je Bereich und alle Auffälligkeiten mit Empfehlung und Link – AD-Hygiene, inaktive Konten, Freigaben, offene Updates (KEV/EPSS), Zertifikate, Datensicherung, Sicherheitsampel der Rechner sowie die letzten Geräte-, Drucker- und Netzwerkgeräte-Prüfungen. HTML + CSV, mit `-Send` per Mail/Teams. *Automatisch per Mail einrichten* legt die geplante Aufgabe `\DomainUpdate\DomainUpdate-Sicherheitsbericht` an (Tag im Monat, Uhrzeit, Empfänger, gMSA oder Konto; `Register-DUSecurityReportSchedule`, entfernen mit `Unregister-DUSecurityReportSchedule`). Der Bericht ändert nichts.

## Neu in v4.7: Überwachung – Updates nach Dringlichkeit, Zertifikate, Datensicherung

Menü **Prüfen und Überwachen** (offene Updates nach Dringlichkeit: **Updates und Software**) bzw. `Ueberwachung\Ueberwachung.cmd`. Alles nur lesen, nichts wird geändert.

**Offene Updates nach Dringlichkeit** (`Get-DUVulnOverview`): baut auf der Priorisierung P1–P4 auf (seit v3.0). Ausgewertet wird der letzte Scan-/Installationslauf je Computer (Details.csv der letzten 30 Tage), nur noch offene Updates und Pakete, zusammengefasst je Update mit Anzahl und Namen der betroffenen Computer, KEV-Nummern, **CISA-Frist** (überschrittene Fristen markiert), höchstem EPSS-Wert und CVEs. Im Fenster: Beschreibung bei Microsoft bzw. im KEV-Katalog öffnen, CVE in der NVD öffnen, **betroffene Computer in der Hauptliste anhaken** (danach wie gewohnt installieren).

**Ablaufende Zertifikate** (`Get-DUCertificateHealth`): Computerzertifikate aller Server per WinRM (Speicher *Eigene Zertifikate*, *Remotedesktop*, *Webhosting*), Zertifikate der Weboberflächen aus der letzten Netzwerkgeräte-Prüfung und zusätzliche HTTPS-Adressen aus `Monitoring.Urls` (z. B. Mailserver, Portal). Rot = abgelaufen oder < 30 Tage, Gelb = < 60 Tage; ist für denselben Namen schon ein neueres Zertifikat da, steht das alte nur als Info. Zertifikate einer Zertifizierungsstelle werden besonders markiert (Link Microsoft Learn: Erneuern der Stammzertifizierungsstelle).

**Datensicherung** (`Get-DUBackupHealth`) je Server: **Windows Server-Sicherung** (Get-WBSummary: letzte erfolgreiche Sicherung, Ergebnis, Versionen, nächster Lauf), **Veeam** (Agent und Backup & Replication über das Ereignis 190 „Auftrag beendet“), andere bekannte Sicherungsprogramme (Acronis, Backup Exec, Arcserve, …: nur erkannt) und **Schattenkopien** je Laufwerk. Rot = letzte erfolgreiche Sicherung älter als 26 Stunden, letzter Lauf fehlgeschlagen oder gar keine Sicherung erkannt. Links: Microsoft Learn (WindowsServerBackup, Schattenkopien) bzw. Veeam-Hilfe.

**Bericht** (`Export-DUMonitorReport`): alle drei Prüfungen als HTML und CSV, mit `-Send` per Mail/Teams (Einstellungen `Reporting`/`Notify`), mit `-OnlyIssues` nur Auffälligkeiten. Täglich automatisch z. B. per Aufgabenplanung (als Konto mit Rechten auf den Servern bzw. gMSA):
```
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module 'C:\DomainUpdate\DomainUpdate\DomainUpdate.psd1'; Export-DUMonitorReport -OnlyIssues -Send"
```

Einstellungen im Abschnitt `Monitoring` der Konfiguration (optional; ohne Abschnitt gelten die Standardwerte): Warntage für Zertifikate, zusätzliche Webadressen, Höchstalter der Sicherung und der Schattenkopien, ausgewertete Tage.

## Neu in v4.6.1: Benutzer löschen

Im Fenster **Benutzer** gibt es *Löschen …* (Rechtsklick oder Knopf) bzw. `Benutzer\Benutzer-Loeschen.cmd`:
- **Eingebaute Konten** (Administrator, Gast, krbtgt, kritische Systemobjekte) werden **nie** gelöscht.
- **Warnung** bei System-/Dienstkonten (SM_*, Exchange, SharePoint, SBS, Konten mit SPN), Admin-Gruppen, Anmeldung in den letzten 30 Tagen und noch aktiven Konten – diese nur nach extra Bestätigung.
- Vorher **Sicherung aller Attribute und Gruppen** (`Cache\AdBackup\<Zeit>\UserDelete_<Name>.json`).
- **AD-Papierkorb**: Ist er aus, bietet DomainUpdate an, ihn zu aktivieren (Microsoft-Empfehlung, nicht rückgängig zu machen). Mit Papierkorb: *Gelöschte wiederherstellen …* holt das Konto mit SID, Gruppen und Attributen zurück (`Restore-DUDeletedUser`).
- **Basisordner**: unverändert lassen oder archivieren (umbenennen in `<Name>_geloescht_<Datum>`); löschen nur in `Benutzer-Loeschen.cmd` bzw. mit `Remove-DUUser -HomeFolder Delete` (nur wenn der Ordner wie der Anmeldename heißt).

## Netzwerkgeräte, Fernwartungskarten, Treiber und BIOS (ab v4.6, optional)

Menü **Netzwerk → Netzwerkgeräte und Fernwartung prüfen** bzw. `Geraete-Hygiene\Netzwerkgeraete-Pruefung.cmd`. Geprüft werden die Geräte aus der letzten Netzwerkdokumentation (oder ein neuer Scan) ohne Windows-PCs und Drucker: Switches, Router, Firewalls, Access Points, NAS und Fernwartungskarten (**iDRAC, iLO, XClarity, Supermicro-BMC**). Erkennung **ohne Anmeldung**: SNMP nur lesen, Startseite der Weboberfläche, Redfish-Dienststamm (`/redfish/v1/`), bei iLO zusätzlich `xmldata`.

| Id | Prüfung |
|---|---|
| N00/N01 | Hersteller, Modell, Firmware-Stand mit Link zur Firmware-Seite des Herstellers |
| N02 | aktiv ausgenutzte Lücken des Herstellers (CISA KEV, 24 Monate): **Rot**, wenn sie zum Produkt passen, sonst Gelb; Link zur CVE-Suche (NVD) für das Modell |
| N03 | unsichere Verwaltung: Telnet, FTP, Weboberfläche nur per HTTP, SNMP-Community „public“ |
| N04 | Standard-Zugangsdaten laut Hersteller – **nur als Hinweis, werden nie ausprobiert** |
| N05 | Fernwartungskarte im selben Netz wie Arbeitsstationen (eigenes Verwaltungs-VLAN empfohlen) |
| N06 | Zertifikat der Weboberfläche: abgelaufen, läuft bald ab, selbstsigniert |

*Firmware der Fernwartungskarte auslesen …* (Redfish, mit einem Konto der Karte; Kennwort wird nicht gespeichert) zeigt alle Firmware-Stände des Servers: BIOS, iDRAC/iLO, RAID, Netzwerkkarten, Netzteile. Firmware einspielen über die Weboberfläche der Karte bzw. das Herstellerwerkzeug (Link) – das Tool spielt keine Netzwerk-Firmware selbst ein.

**Treiber und BIOS** (Menü *Updates und Software → Treiber und BIOS* bzw. `Treiber-BIOS.cmd`): Treiber ohne Microsoft-Treiber mit Alter, BIOS-Stand, Link zur Treiberseite des Herstellers. Auf Dell-Geräten mit **Dell Command | Update**: neue Treiber/BIOS suchen (ändert nichts) und optional installieren (ohne Neustart, Rückfrage).

Einstellungen im Abschnitt `NetDeviceHealth` der Konfiguration (optional).

## Druckerhygiene (ab v4.5, optional)

Menü **Drucker → Druckerhygiene prüfen** bzw. `Drucker\Drucker-Hygiene.cmd`. Die Prüfung ändert nichts: Druckserver per WinRM, Netzwerkdrucker per SNMP v2c (nur lesen, Community aus `Network.SnmpCommunity`) und kurzem Verbindungstest auf Telnet/FTP/HTTP/HTTPS. Jede Zeile hat Ampel, Empfehlung, Link zur Microsoft-Anleitung und – wo der Hersteller erkannt wird – den Link zur **Treiber-/Firmware-Seite des Herstellers** (HP, Brother, Kyocera, Canon, Ricoh, Lexmark, Xerox, Konica Minolta, Epson).

| Id | Prüfung |
|---|---|
| S01–S05 | Server: Spooler auf Domänencontroller, Point and Print (KB5005652), Druckprotokoll an?, ungenutzte Treiber, Hinweis Windows-geschützter Druckmodus |
| P01 | klare Benennung: keine Leer-/Sonderzeichen/Umlaute, Freigabename = Druckername, keine „(Kopie 1)“ – mit **Namensvorschlag** *Standort-Modell* |
| P02 | Standort und Kommentar gepflegt (Knopf *Standort/Kommentar setzen …*) |
| P03 | freigegeben und/oder im AD veröffentlicht |
| P04 | **zuletzt genutzt** (Druckprotokoll, Ereignis 307; nur Druckername, Zeit, Anzahl) – Hinweis ab 90 Tagen ohne Auftrag |
| P05 | Treiber: Typ 3/4, paketfähig, Alter |
| P06 | Firmware-Stand (SNMP) mit Link zur aktuellen Firmware beim Hersteller |
| P07 | bekannte, aktiv ausgenutzte Lücken für Drucker des Herstellers (CISA KEV) und Link zur CVE-Suche (NVD) für das Modell |
| P08 | Anschluss: WSD statt Standard-TCP/IP, LPR, SNMP-Community „public“ |
| P09 | Netzwerkdienste am Drucker (Telnet, FTP, nur HTTP); Standard-Kennwort der Weboberfläche nur als **Hinweis** – wird **nie ausprobiert** |
| P10–P12 | Status/hängende Aufträge, Verbrauchsmaterial, doppelte Warteschlangen für dasselbe Gerät |

**Korrekturen** (Rechtsklick → *Korrigieren …* bzw. `Drucker-Korrektur.cmd`): im AD veröffentlichen, Druckprotokoll einschalten, alte Aufträge löschen, Point and Print absichern, ungenutzte Treiber entfernen; als Härtung: Spooler auf dem DC deaktivieren (nur ohne freigegebene Drucker). Umbenennen macht das Tool bewusst nicht automatisch (UNC-Pfade und Zuweisungen ändern sich) – der Namensvorschlag steht im Detailbereich. Immer Vorschau, Rückfrage (Standard Nein), Sicherung `Cache\AdBackup\<Zeit>\Drucker_<Korrektur>.json`, rückgängig mit *Rückgängig machen …* bzw. `Restore-DUPrinterHealthFix -Path`. Bericht: `Export-DUPrinterHealthReport`.

Einstellungen im Abschnitt `PrinterHealth` der Konfiguration (optional; ohne Abschnitt gelten die Standardwerte).

## Korrektur v4.5.1

- **Druckerhygiene ohne eingetragenen Druckserver**: Ist `Printers.Servers` nicht gesetzt und kein Drucker im AD veröffentlicht, sucht DomainUpdate jetzt alle aktiven Server im AD per WinRM nach freigegebenen Druckern (`Find-DUPrintServer`) und zeigt den Vorschlag zur Bestätigung an (änderbar, mehrere mit Komma). Gilt auch für *Drucker verwalten* und die Zuweisungen. Dauerhaft: `Printers = @{ Servers = @('SERVER01') }` in der Konfiguration.

## Neu in v4.5

- **Druckerhygiene** (siehe oben).
- **Knopfleisten** in allen Dialogen brechen um, wenn das Fenster zu schmal ist (kein abgeschnittener Knopf mehr); Kennwortdialog breiter.

## Neu in v4.4: Sicherheitsvorlagen als Vorschlag, Kennwortrichtlinie, Tabellen

- **Sicherheitsvorlagen**: Die Liste ist kompakt (Erläuterung und Herstellerlink im Detailbereich unten). *Vorschlag anzeigen und setzen …* öffnet vor dem Setzen eine Vorschlagsliste: jede Einstellung mit Erläuterung, Haken je Zeile, Knöpfe *Alle / Keine / Nur markierte*, **Wert und Ziel-GPO je Zeile änderbar** (eigene Werte werden geprüft). Danach Zusammenfassung und Rückfrage, vorher Backup-GPO. Konsole: `Sicherheitsvorlagen.cmd` → *V* geht die Einstellungen einzeln durch (J/N/eigener Wert).
- **Kennwortrichtlinie, eigene Werte**: eigener Knopf **„In Richtlinie setzen …“** (Vorschau, Rückfrage, Sicherung); *Nur prüfen* ändert nichts.
- **Tabellen**: Text bricht nur noch an Leerzeichen um, reine Links stehen einzeilig (… am Ende, voller Link im Tooltip) – keine riesigen Zeilen mehr.
- Menü **AD-Hygiene** heißt jetzt **Hygiene** (AD und Geräte).

## Korrektur v4.3.4

- Sicherheitsvorlagen per GPO: Liste blieb leer („Das Argument für den Parameter Product kann nicht überprüft werden“). Ohne Produktauswahl wurde unter Windows PowerShell 5.1 ein leerer Wert weitergereicht; jetzt werden alle Produkte geprüft.

## Korrektur v4.3.3

- Gruppenrichtlinien-Liste: Einlesen der GPOs komplett neu und mit einfachsten PowerShell-5.1-Mitteln aufgebaut. Eine einzelne fehlerhafte GPO leert die Liste nicht mehr, sie erscheint mit *Lesefehler* im Status. Verknüpfungen an der Domäne selbst werden jetzt als „contoso.local (Domäne)“ angezeigt.
- Fehler im Protokoll zeigen jetzt zusätzlich die Aufrufkette (*Stelle:*) und die eigentliche Ursache.

## Korrektur v4.3.2

- **Gruppenrichtlinien-Liste blieb leer** („Die Argumenttypen stimmen nicht überein“): Die GPO-Versionsnummer wurde mit einem Bit-Schiebe-Operator auf einer 64-Bit-Zahl zerlegt, was Windows PowerShell 5.1 ablehnt. Jetzt rein rechnerisch; gleiche Stelle auch bei Druckertreiber-Versionen und SNMP (Netzwerkscan) bereinigt.
- Fehler beim Laden einer Liste stehen jetzt mit Fenstername und Fundstelle (Datei:Zeile) im Protokoll.

## Darstellung (ab v4.2)

In allen Tabellen werden lange Texte **in die nächste Zeile umgebrochen** statt abgeschnitten; die Zeile wird entsprechend höher. Links (z. B. Microsoft Learn) sind **blau unterstrichen und per Klick zu öffnen**.

**Netzwerkplan (ab v4.2.1):** Das Fenster öffnet sich passend zur Bildschirmgröße, der Plan wird beim Öffnen und bei jeder Größenänderung **eingepasst** (Spalten je Netz brechen nach verfügbarer Breite um, notfalls wird bis 55 % verkleinert). Zoom mit **Strg + Mausrad** oder den Knöpfen − / + / 100 %; *Einpassen* stellt die automatische Anpassung wieder her.

## Startprobleme

Startet die GUI nicht, steht der Grund in **GUI-Startfehler.log** im Programmordner; zusätzlich erscheint eine Fehlermeldung (statt eines kurz aufblitzenden Fensters).

## Netzwerkplan (ab v4.1)

Menü **Netzwerk > Netzwerkplan (grafisch)** bzw. Knopf *Netzwerkplan* auf der Registerkarte *Netzwerk & Domäne*. Grundlage ist die letzte Erfassung mit Netzwerkscan.

- Oben das Internet, darunter die Gateways, darunter je Netz ein Kasten mit Spalten: **Server/DCs, Arbeitsplätze, Drucker, Switches/APs/Netzwerk, Sonstige, Neu/unbekannt**.
- Punkt je Gerät: grün erreichbar, orange neu seit dem letzten Scan, rot unbekannt (nicht freigegeben, nicht im AD), grau nicht mehr erreichbar. *Erreichbarkeit jetzt prüfen* pingt alle Geräte live.
- **Klick**: Systemdetails (Rechner im AD) bzw. Weboberfläche (Drucker, Switches, Gateways …). **Rechte Maustaste**: Fernzugriff (RDP, C$, PowerShell, Dienste, Ereignisanzeige, Dauer-Ping), Weboberfläche, IP kopieren, Gerät als bekannt freigeben.
- Suche und Filter *nur neue/unbekannte*; *Als HTML/PDF speichern* (A3 quer). Der Plan ist außerdem Teil der Dokumentation Netzwerk & Domäne.

```powershell
Export-DUNetworkMap -Format Html,Pdf -Open
```

## AD-Hygiene und Best Practices (ab v4.0, optional)

Menü **Prüfen und Überwachen → Active Directory** bzw. `AD-Hygiene\AD-Pruefung.cmd` und `AD-Hygiene\AD-Korrektur.cmd`. Die Prüfung ändert nichts; sie liest das AD (ohne RSAT) und fragt DCs und aktive Server per WinRM ab. Ergebnis als Ampel (Rot = dringend, Gelb = empfohlen, Info) mit Empfehlung und betroffenen Objekten, auf Wunsch als Bericht (HTML/PDF/CSV).

| Bereich | Prüfungen | automatische Korrektur (optional) |
|---|---|---|
| Zeit | Zeitquelle PDC-Emulator (externer NTP), übrige Systeme NT5DS, Abweichung | PDC auf NTP-Server (AdHealth.NtpServers), übrige auf Domänenhierarchie |
| Sicherung | Alter der letzten AD-Sicherung (Systemstatus), Sicherungssoftware auf DCs, Schattenkopien, AD-Papierkorb, Tombstone-Lebensdauer | AD-Papierkorb aktivieren (nicht umkehrbar) |
| Konten | inaktive Benutzer/Computer (AdHealth.StaleDays), unsichere Kontoeinstellungen (kein Kennwort nötig, umkehrbar, DES, ohne Vorauthentifizierung), Gastkonto, Administratorkonto | deaktivieren (nicht löschen), Einstellungen bereinigen, Gast deaktivieren |
| Privilegierte Konten | Domänen-/Organisations-/Schema-Admins, Operatoren-Gruppen, Admins mit SPN, verwaiste adminCount, Protected Users, krbtgt-Kennwortalter, uneingeschränkte Delegierung, MachineAccountQuota, Prä-Windows-2000-Zugriff, LAPS-Abdeckung | Protected Users, krbtgt zurücksetzen (je Lauf einmal, 2. frühestens nach 10 h), MachineAccountQuota = 0 |
| Dienstkonten | Dienste, geplante Aufgaben und IIS auf DCs und Servern, die unter einem Administratorkonto (V1), einem Personenkonto (V2) oder einem Dienstkonto mit festem Kennwort (V3) laufen; gelesen werden nur Kontonamen, nie Kennwörter. Clients prüft die Geräteprüfung (G22). In Programmen und Geräten hinterlegte Anmeldedaten sind nicht enthalten | – (nur Empfehlungen, einzeln umstellen) |
| Protokolle | SMBv1, SMB-Signierung, LDAP-Signierung/Channel Binding, NTLM-Ebene, Druckwarteschlange auf DCs | SMBv1 aus, Signierung erzwingen, LDAP-Signierung, NTLMv2 only, Spooler auf DCs aus |
| Domänencontroller | Anzahl DCs, Replikation (repadmin), dcdiag, SYSVOL per DFSR, Funktionsebenen, freier Speicher, FSMO-Rollen, Standardort neuer Computer | – (nur Empfehlungen) |
| DNS | Alterung/Aufräumen | Aufräumen auf einem DC (7 Tage) + Alterung der AD-Zonen |

In der Liste zeigt ein Symbol den Status (rotes Kreuz = dringend, Warndreieck = empfohlen, Haken = in Ordnung, i = Info). **Rechte Maustaste** auf einen Prüfpunkt öffnet Details, *Korrigieren …* und *Anleitung (Microsoft Learn)* – die passende Herstellerseite, gerade für Punkte ohne automatische Korrektur (auch im Bericht verlinkt). Doppelklick öffnet die Details. Wo das Tool nicht selbst korrigiert, es aber per Skript geht, gibt es ein **fertiges PowerShell-Skript** (anzeigen, kopieren, speichern, im ISE öffnen oder als Admin ausführen; `AD-Hygiene\AD-Skript.cmd`): Schattenkopien einrichten (VSS-Speicher + geplante Aufgabe werktags 7 und 12 Uhr), Windows Server-Sicherung des DCs, Windows LAPS (Schema, Rechte, GPO), „Kennwort läuft nie ab“ entfernen, verwaiste adminCount, uneingeschränkte Delegierung, SPNs von Admins, Prä-Windows-2000-Gruppe, Zeit-Resync, Replikation anstoßen, dcdiag ausführlich, redircmp. Auch diese Skripte zeigen vorher an, was sie tun, und fragen J/N (Standard Nein). Jede Korrektur: Vorschau (`-WhatIf`), Rückfrage (Standard **Nein**), vorher Sicherung der alten Werte bzw. Objekte unter `Cache\AdBackup`. Bei kritischen Punkten (Papierkorb, krbtgt, LDAP-Signierung, NTLM) gibt es eine zusätzliche Warnung. Einstellungen im Abschnitt `AdHealth` der Konfiguration (Schwellwerte, NTP-Server, OU für deaktivierte Konten, Ausnahmen).

```powershell
Get-DUAdHealth | Format-Table Id, Ampel, Pruefung, Wert -AutoSize
Invoke-DUAdHealthFix -Id K1 -Target alt.benutzer -WhatIf      # Vorschau
Export-DUAdHealthReport -Cached -Format Html,Pdf -Open
```

## Drucker (ab v3.9, optional)

Menü **Drucker** bzw. `Drucker\Drucker.cmd`. Druckserver: `Printers = @{ Servers = @('SERVER01') }` in der Konfiguration, sonst automatisch die Server mit im AD veröffentlichten Druckern. Zugriff per WinRM.

- **Drucker verwalten**: Liste aller Drucker (Freigabe, im AD veröffentlicht, Treiber, IP, Standort, Status, Aufträge); neu anlegen (TCP/IP-Anschluss, Treiber, Freigabe, Veröffentlichung), freigeben/veröffentlichen, Standort/Kommentar ändern, Weboberfläche öffnen, entfernen (Einstellungen werden vorher gesichert).
- **Treiber installieren**: aus einem Ordner mit entpacktem Treiber (.inf) auf dem Druckserver oder auf Clients (Ordner wird per WinRM kopiert, `pnputil`). Auf Clients vorinstallierte Treiber verhindern Admin-Abfragen beim Verbinden – seit PrintNightmare dürfen Benutzer keine Treiber mehr selbst installieren.
- **Zuweisung per Gruppenrichtlinie (ab v4.2: zuerst der Bestand)**: zuerst alle bestehenden Zuweisungen – Gruppenrichtlinien-Einstellungen **jeder GPO** (Benutzer und Computer), **Bereitgestellte Drucker** der Druckverwaltung und Druckerverbindungen aus **Anmeldeskripten** (VBS, printui, Add-Printer, con2prt). Dann **Ändern** in derselben GPO (Drucker, Standarddrucker, Gruppen, Systeme), **Entfernen**, **GPO im Editor öffnen**, **Skript öffnen**. **Neu** landet in der GPO, die bereits Drucker enthält (sonst *DomainUpdate - Drucker*). Vorher Backup-GPO. CMD: `Drucker.cmd` → `L`, `M`, `X`, `Z`.
- **Druckerbericht** (HTML/PDF/CSV) mit Hinweisen: Druckwarteschlange auf einem DC, unsichere Treiberinstallation, nicht freigegebene/nicht veröffentlichte Drucker, Fehlerstatus, volle Warteschlangen, nicht paketfähige Typ-3-Treiber, ungenutzte Treiber, Zuweisungen auf nicht mehr vorhandene Freigaben und **niedriger Toner** (aus dem SNMP-Netzwerkscan).

```powershell
Get-DUPrinter -ComputerName SERVER01 | Format-Table Name, Unc, Driver, IP, Status
Add-DUPrinter -ComputerName SERVER01 -Name Empfang-MFP -Driver 'HP Universal Printing PCL 6' -IP 192.168.1.50 -ShareName Empfang -Publish -WhatIf
Install-DUPrinterDriver -ComputerName PC02 -InfFolder D:\Treiber\HP_UPD -DriverName 'HP Universal Printing PCL 6'
New-DUPrinterMap -Path '\\SERVER01\Empfang' -Group GG-Empfang -Default
Get-DUPrinterMap | Format-Table Path, GroupText, SystemsText, Kind, Part, Source, Uid
Set-DUPrinterMap -GpoName 'DomainUpdate - Drucker' -Uid '{…}' -Group GG-Empfang,GG-Chef -WhatIf
Export-DUPrinterReport -Format Html,Pdf -Open
```

## Schwierige Rechner: außerhalb der Domäne, anderes Subnetz, Profil „Öffentlich“ (ab v3.5.2)

**Am Rechner:** `Tools\Rechner-Einrichten.cmd` und `Tools\Rechner-Einrichten.ps1` zusammen auf den Rechner kopieren (z. B. USB-Stick) und per Doppelklick starten (fordert Adminrechte an). Abgefragt werden Update-Server-IP bzw. Subnetz, Netzwerkprofil, lokale Admins und Wake-on-LAN; vor dem Ausführen werden alle Einstellungen angezeigt. Das Skript

1. stellt Netzwerkprofile von **Öffentlich auf Privat** (Domänennetz bleibt),
2. schaltet **WinRM** ein (Dienst automatisch, HTTP-Listener, Remoting; Fallback `winrm quickconfig`),
3. öffnet die **Firewall** für WinRM 5985 und Ping **nur vom Update-Server/Subnetz, in allen Profilen** (auch über Subnetzgrenzen),
4. setzt ohne Domäne **LocalAccountTokenFilterPolicy = 1**, damit ein lokaler Administrator remote volle Rechte hat,
5. schaltet optional **Wake-on-LAN** ein (Netzwerkkarte, Schnellstart aus) und zeigt die MAC-Adresse,
6. endet mit einer **Diagnose** (Dienst, Listener, Profile, Firewall, Erreichbarkeit des Servers) und sagt, was auf dem Server noch zu tun ist.

Protokoll: `C:\ProgramData\DomainUpdate\Setup\`. Nur prüfen: Auswahl „D“ bzw. `-Diagnose`.

**Auf dem Update-Server** (nur für Rechner außerhalb der Domäne oder Zugriff per IP): `Einrichtung\Fremdrechner-Zulassen.cmd` bzw. Menü *Hilfe › Rechner außerhalb der Domäne zulassen*. Trägt den Rechner in **TrustedHosts** ein (vorhandene Einträge bleiben), speichert die Zugangsdaten eines **lokalen Administrators** verschlüsselt (DPAPI, nur auf diesem Server lesbar, Ordner `Config\Credentials` nur für Administratoren/SYSTEM) und testet die Anmeldung. Danach nutzt das Tool diese Zugangsdaten automatisch für genau diesen Rechner (Scan, Update, Neustart, Systemdetails, Software …); alle anderen Rechner laufen wie bisher mit dem angemeldeten Konto. Den Rechner in der GUI mit demselben Namen bzw. derselben IP hinzufügen.

```powershell
Set-DUComputerCredential -ComputerName 192.168.5.20,KASSE01      # fragt nach Zugangsdaten, TrustedHosts + Test
Get-DUComputerCredential                                         # Übersicht (ohne Kennwörter)
Remove-DUComputerCredential -ComputerName KASSE01
Add-DUTrustedHost -ComputerName 192.168.5.*
```

## Software gezielt installieren / deinstallieren

Menü **Updates und Software** (auch Rechtsklick und Detailfenster):

- **Installieren:** im winget-Katalog suchen, Treffer markieren und/oder winget-IDs eintragen → wird auf den angehakten Computern als SYSTEM installiert (bzw. aktualisiert, falls schon vorhanden). Der Server lädt das Paket einmal in den Cache, die Clients holen es von dort; sonst laden sie selbst. Keine Windows Updates, kein Neustart. Fortschritt wie bei Updates in Spalte „Ergebnis / Fortschritt“.
- **Deinstallieren:** Liste aller Programme aus dem Inventar der angehakten Computer (mit „installiert auf“). Markieren → wird nur dort deinstalliert, wo es installiert ist. Alternativ winget-Id, MSI-ProductCode `{…}` oder exakten Programmnamen eintragen. Reihenfolge: winget → `msiexec /x` → stiller Deinstallationsbefehl des Herstellers → Inno/NSIS-Schalter. Programme ohne stillen Deinstallationsweg werden gemeldet, nicht angefasst.

PowerShell:

```powershell
Find-DUSoftware firefox
Install-DUSoftware   -ComputerName WSCLIENT,DESKTOP10 -Id 7zip.7zip, Mozilla.Firefox
Uninstall-DUSoftware -ComputerName WSCLIENT -Name 7zip.7zip, 'Notepad++ (64-bit x64)'
Invoke-DomainUpdate  -ComputerName WSCLIENT -InstallIds 7zip.7zip       # gleiche Wirkung wie Install-DUSoftware
```

Hinweis: Programme, die nur im Benutzerprofil installiert sind (Bereich „Benutzer“, z. B. manche Teams/Zoom-Versionen), lassen sich als SYSTEM oft nicht entfernen.

## Läuft gerade eine Installation?

Menü *Computer › Läuft gerade eine Installation?* bzw. `Updates\Installation-Pruefen.cmd` / `Get-DUInstallActivity`. Geprüft werden: DomainUpdate-Worker, Windows-Update-Installer (`IsBusy`), TiWorker (Komponenteninstallation), MSI-Installationen, wusa, DISM, winget, Chocolatey. Zusätzlich angezeigt: Neustart ausstehend, angemeldeter Benutzer. Ergebnis steht in der Spalte „Aktivität“.

Vor jeder Installation prüft das Tool das automatisch. Ab v5.0.4 **wartet** es bis zu `Execution.BusyWaitMinutes` (Standard 5) und prüft alle 30 Sekunden erneut. Nur Computer, die danach noch beschäftigt sind, werden ausgelassen (Status **Beschäftigt**, mit Grund in der Ergebniszeile). TiWorker und DISM zählen seit v5.0.4 nur noch als Hinweis, weil sie nach fast jedem Scan oder Defender-Update kurz weiterlaufen und eine Installation nicht verhindern. Abschalten: `Execution.SkipIfBusy = $false` bzw. `-IgnoreBusy`.

## Ausgaben je Lauf

| Datei | Inhalt |
|---|---|
| `Report.html` | Übersicht mit Status je Client und Liste aller Updates/Pakete |
| `Summary.csv` | Eine Zeile je Client (Status, Zähler, Neustart, Fehler) |
| `Details.csv` | Jedes Update/Paket mit KB/Id, Version, Schweregrad, CVEs, Aktion, Ergebnis |
| `Inventory.csv` | Installierte Software je Client |
| `BySoftware.csv` | Je KB/Paket: auf wie vielen Rechnern ausstehend, installiert, fehlgeschlagen, mit Rechnernamen |
| `DomainUpdate.log` | Ablauf-Log; auf den Clients zusätzlich `C:\ProgramData\DomainUpdate\worker.log` |

Status: `Success`, `Partial` (einzelne Updates/Pakete fehlgeschlagen), `Failed`, `Unreachable`, `Busy` (Installation lief bereits, ausgelassen). CSVs nutzen `;` als Trennzeichen (Excel-DE).

## Wichtige Einstellungen

- `WindowsUpdate.Source`: Ohne WSUS lädt `Default` direkt von Windows Update. `MicrosoftUpdate` bringt zusätzlich Updates für andere Microsoft-Produkte, auf Servern dann aber auch SQL-Server-Updates. Für Server lieber bei `Default` bleiben. Da jeder Client selbst aus dem Internet lädt, verteilt `RandomDelayMinutes` die Last. Windows-Übermittlungsoptimierung (Peer-to-Peer im LAN, per GPO „Download-Modus 1“) spart zusätzlich Bandbreite.
- `Winget.ExcludeIds`: Software, die anders verwaltet wird (Office, Teams, Fachanwendungen) oder deren Updates erst getestet werden müssen.
- `Winget.IncludeIds`: Wenn gesetzt, werden nur diese Pakete aktualisiert (vorsichtiger Start).
- `Winget.InstallIds`: Standardsoftware, die überall installiert sein soll, z. B. `@('7zip.7zip','Mozilla.Firefox','Notepad++.Notepad++')`.
- `Reboot.SkipIfUserLoggedOn = $true`: kein Neustart, solange jemand angemeldet ist.

## Grenzen und Hinweise

- winget im SYSTEM-Kontext aktualisiert Pakete, die **maschinenweit** installiert sind. Programme, die nur im Benutzerprofil liegen (z. B. manche Zoom-/Spotify-Installationen), werden so nicht erfasst.
- Pakete aus dem Microsoft Store (`msstore`) werden bewusst ausgelassen.
- Die winget-Ausgabe wird als Text geparst (sprachunabhängig über die Spaltenköpfe). Bei sehr langen Namen mit Sonderzeichen kann eine Zeile gelegentlich übersprungen werden.
- Kein Upgrade auf neue Windows-Versionen (Funktionsupdates sind ausgeschlossen); das gehört in einen eigenen, geplanten Rollout.

## Sicherheit (optional)

**Dienstkonto (gMSA)** statt Admin-Kennwort im Task: Menü *Sicherheit › Dienstkonto (gMSA) einrichten* bzw. `Einrichtung\gMSA-Einrichten.cmd` / `New-DUServiceAccount -TargetOU 'OU=Computer,DC=contoso,DC=local'`. Legt an: KDS-Stammschlüssel (falls fehlend), Gruppe `DU-UpdateAdmins`, gMSA `gmsa-update` (Kennwort verwaltet das AD, abrufbar nur für den Update-Server), installiert es auf dem Server und erstellt die GPO „DomainUpdate - Update-Konto als lokaler Admin“ (Gruppe → lokale Administratoren der Clients). Danach in *Automatik › Zeitpläne einrichten* `CONTOSO\gmsa-update$` eintragen. Für Server eine eigene OU/GPO verknüpfen. Falls „Install-ADServiceAccount“ scheitert: Update-Server einmal neu starten und erneut ausführen.

**Skriptsignierung:** Menü *Sicherheit › Skripte signieren* bzw. `Einrichtung\Skripte-Signieren.cmd` / `Set-DUScriptSignature`. Braucht ein Codesignatur-Zertifikat (eigene CA, Vorlage „Codesignatur“). Das Zertifikat per GPO als „Vertrauenswürdiger Herausgeber“ verteilen, dann kann die Execution Policy per GPO auf **AllSigned**. Nach jeder Änderung an Skripten oder Konfiguration erneut signieren.

**WinRM über HTTPS (5986):** Voraussetzung ist ein Computerzertifikat je Client (Autoenrollment aus der eigenen CA, Vorlage „Computer“ oder „Webserver“ mit FQDN). Dann Menü *Sicherheit › WinRM über HTTPS auf gewählten einrichten* (`Enable-DUWinRMHttps`, legt Listener + Firewallregel nur für die Server-IP an) und in der Konfiguration `Execution.UseSSL = $true`. Ab dann laufen alle Verbindungen verschlüsselt über 5986. Port 5985 kann danach per GPO geschlossen werden.

## Compliance-Dashboard (optional)

Nach jedem Lauf (und beim Import von Freigabe-Ergebnissen) schreibt das Tool je Computer eine Zeile nach `<Reports>\..\History\compliance.csv`. Tab **Compliance** zeigt daraus die Ampel:

- **Grün:** in den letzten `GreenDays` (14) Tagen vollständig aktuell
- **Gelb:** bis `YellowDays` (30) Tage oder ein offenes P1-Update
- **Rot:** länger, nie aktuell gewesen oder seit mehr als 3 Tagen ohne Unterbrechung P1-Updates offen

**Dashboard öffnen** bzw. `Dokumentation\Compliance-Dashboard.cmd` erzeugt `Compliance.html` mit Ampel je Computer und dem Anteil aktueller Computer je Kalenderwoche. Einstellungen: Bereich `Compliance`.

## Vorschläge für den Ausbau

1. **Freigabe-Liste für Third-Party**: winget-Updates erst nach Test freigeben (Whitelist mit Versionsständen), statt immer „latest“.
2. **Inventar zentral in SQL** statt CSV, wenn viele Clients dazukommen.
