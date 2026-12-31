# =============================================================================
# WinDomain Toolkit v5.7 - Loganalyse: Ereignisprotokolle von Arbeitsstationen und Servern nach festen Regeln auswerten.
# Nur lesen. Regeln (Ids L01-L40) mit Schwellen Gelb/Rot, häufigste Fehler je Computer, Reichweite der Protokolle.
# Ergebnis auch als Datei (Cache\LogAnalysis\letzte-analyse.json) - Datenquelle für Berichte und den KI-Agenten in Toolkit Plus.
# Links: Microsoft Learn/Support (13 per Websuche geprüft, 21.12.2026; übrige auf Übersichtsseiten der jeweiligen Funktion).
# =============================================================================

$script:DULogDocs = @{
    Audit     = 'https://learn.microsoft.com/windows/security/threat-protection/auditing/event-{0}'
    Power41   = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart'
    BugCheck  = 'https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-code-reference2'
    Chkdsk    = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/chkdsk'
    Services  = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/service-control-manager-events'
    Wu        = 'https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors'
    Gpo       = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/applying-group-policy-troubleshooting-guidance'
    Time      = 'https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings'
    Netlogon  = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/troubleshoot-domain-controller-location-issues'
    Kerberos  = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/kerberos-authentication-troubleshooting-guidance'
    Defender  = 'https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus'
    PsLog     = 'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows'
    AdRepl    = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/diagnose-replication-failures'
    Dfsr      = 'https://support.microsoft.com/kb/2846759'
    Sysvol    = 'https://support.microsoft.com/kb/2958414'
    Dns       = 'https://learn.microsoft.com/en-us/windows-server/networking/dns/troubleshoot/troubleshoot-dns-server'
    Whea      = 'https://learn.microsoft.com/en-us/windows-hardware/drivers/whea/'
    Smb1      = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3'
    LogSize   = 'https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-auditing-faq'
    Rdp       = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/rds-client-disconnection-codes-reasons'
}

# Regelkatalog. Q = Abfragen (L = Protokoll, P = Quellen, I = Ereignis-Ids, V = Ebenen 1 Kritisch/2 Fehler/3 Warnung), G = Indizes der Ereignisdaten
# für die Aufschlüsselung (z. B. Konto, Dienst), Rolle = Alle/Server/DC/Client, Gelb/Rot = ab wie vielen Ereignissen innerhalb von 7 Tagen (0 = nie).
# Bei längeren Zeiträumen zählt die schlimmste Woche (Peak), nicht die Summe: Ein Lauf über 31 Tage ist damit nie strenger als vier Wochenläufe,
# und ein kurzer Angriff irgendwo im Monat bleibt rot. M = Virenfunde nach Bereinigung trennen, A = Zustand des Virenschutzes mitlesen (ab 5.13).
$script:DULogRules = @(
    @{ Id = 'L01'; Bereich = 'Hardware';   Pruefung = 'Datenträgerfehler (fehlerhafte Blöcke, E/A-Fehler)'; Rolle = 'Alle'; Gelb = 1; Rot = 3
       Q = @(@{ L = 'System'; P = @('disk'); I = @(7, 11, 51, 153) }); G = @(0)
       Empfehlung = 'Datenträger prüfen (SMART-Werte, Herstellertool), Sicherung kontrollieren und Austausch planen. Bei RAID den Controller-Status prüfen.'; Doku = 'Chkdsk' }
    @{ Id = 'L02'; Bereich = 'Hardware';   Pruefung = 'Dateisystemfehler (NTFS beschädigt)'; Rolle = 'Alle'; Gelb = 1; Rot = 3
       Q = @(@{ L = 'System'; P = @('Ntfs', 'Microsoft-Windows-Ntfs'); I = @(55, 137, 140) }, @{ L = 'System'; P = @('Ntfs', 'Microsoft-Windows-Ntfs'); I = @(98); V = @(1, 2, 3) }); G = @()   # 98 als Information heißt „Volume ist fehlerfrei“ und zählt nicht
       Empfehlung = 'chkdsk /scan auf dem betroffenen Laufwerk ausführen (bei Bedarf /f beim nächsten Neustart). Vorher Sicherung prüfen.'; Doku = 'Chkdsk' }
    @{ Id = 'L03'; Bereich = 'Hardware';   Pruefung = 'Hardwarefehler (WHEA: CPU, Arbeitsspeicher, PCIe)'; Rolle = 'Alle'; Gelb = 1; Rot = 3
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-WHEA-Logger'); I = @(1, 17, 18, 19, 46, 47) }); G = @()
       Empfehlung = 'Hardwarediagnose des Herstellers ausführen, BIOS/Firmware und Chipsatztreiber aktualisieren. Häufen sich die Meldungen: Hersteller-Support.'; Doku = 'Whea' }
    @{ Id = 'L04'; Bereich = 'Stabilität'; Pruefung = 'Unerwartetes Ausschalten (Stromausfall, Hängen, Ausschalter)'; Rolle = 'Alle'; Gelb = 1; Rot = 3
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-Kernel-Power'); I = @(41) }, @{ L = 'System'; P = @('EventLog'); I = @(6008) }); G = @()
       Empfehlung = 'Ursache klären: Stromversorgung/USV, Überhitzung, Treiber. Bei Servern USV und Herunterfahren bei Stromausfall prüfen.'; Doku = 'Power41' }
    @{ Id = 'L05'; Bereich = 'Stabilität'; Pruefung = 'Bluescreens (Systemabsturz)'; Rolle = 'Alle'; Gelb = 1; Rot = 2
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-WER-SystemErrorReporting'); I = @(1001) }); G = @(0)
       Empfehlung = 'Fehlercode (BugCheck) im Beispiel nachschlagen, Treiber und BIOS aktualisieren, Speichertest ausführen.'; Doku = 'BugCheck' }
    @{ Id = 'L06'; Bereich = 'Dienste';    Pruefung = 'Dienste unerwartet beendet'; Rolle = 'Alle'; Gelb = 1; Rot = 10
       Q = @(@{ L = 'System'; P = @('Service Control Manager'); I = @(7031, 7034) }); G = @(0)
       Empfehlung = 'Betroffenen Dienst prüfen (Anwendungsprotokoll zur selben Zeit, Updates der Software). Wiederholt sich der Absturz: Hersteller.'; Doku = 'Services' }
    @{ Id = 'L07'; Bereich = 'Dienste';    Pruefung = 'Dienste starten nicht'; Rolle = 'Alle'; Gelb = 3; Rot = 20
       Q = @(@{ L = 'System'; P = @('Service Control Manager'); I = @(7000, 7001, 7009, 7011, 7023, 7024) }); G = @(0)
       Empfehlung = 'Starttyp, Anmeldekonto (Kennwort abgelaufen?) und Abhängigkeiten des Dienstes prüfen. Nicht mehr benötigte Dienste deaktivieren.'; Doku = 'Services' }
    @{ Id = 'L08'; Bereich = 'Anwendungen'; Pruefung = 'Anwendungsabstürze und hängende Programme'; Rolle = 'Alle'; Gelb = 5; Rot = 30
       Q = @(@{ L = 'Application'; P = @('Application Error', 'Application Hang'); I = @(1000, 1002) }); G = @(0)
       Empfehlung = 'Häufigstes Programm aktualisieren oder reparieren; bei Office: Add-Ins prüfen. Viele verschiedene Programme: Speicher und Treiber prüfen.'; Doku = '' }
    @{ Id = 'L09'; Bereich = 'Updates';    Pruefung = 'Windows Update: Installation fehlgeschlagen'; Rolle = 'Alle'; Gelb = 1; Rot = 5
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-WindowsUpdateClient'); I = @(20) }); G = @(1)
       Empfehlung = 'Fehlercode im Beispiel nachschlagen; im Toolkit: Updates und Software > Windows Update reparieren (Cache zurücksetzen) und erneut installieren.'; Doku = 'Wu' }
    @{ Id = 'L10'; Bereich = 'Domäne';     Pruefung = 'Gruppenrichtlinien werden nicht angewendet'; Rolle = 'Alle'; Gelb = 2; Rot = 20
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-GroupPolicy'); I = @(1030, 1053, 1054, 1055, 1058, 1129) }); G = @()
       Empfehlung = 'Netzwerk/DNS zum Domänencontroller und Freigabe SYSVOL prüfen (gpresult /h, gpupdate /force). Häufig: falscher DNS-Server am Client.'; Doku = 'Gpo' }
    @{ Id = 'L11'; Bereich = 'Domäne';     Pruefung = 'Kein Domänencontroller erreichbar / Vertrauensstellung'; Rolle = 'Alle'; Gelb = 1; Rot = 10
       Q = @(@{ L = 'System'; P = @('NETLOGON'); I = @(3210, 5719, 5722, 5723, 5805) }); G = @()
       Empfehlung = 'DNS-Einstellung (nur interne DNS-Server), Netzwerkverbindung beim Start und Computerkonto prüfen. 3210/5722: Computerkonto ggf. zurücksetzen (Test-ComputerSecureChannel -Repair).'; Doku = 'Netlogon' }
    @{ Id = 'L12'; Bereich = 'Domäne';     Pruefung = 'Zeitsynchronisation gestört'; Rolle = 'Alle'; Gelb = 2; Rot = 20
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-Time-Service'); I = @(36, 47, 50, 129, 134, 142) }); G = @()
       Empfehlung = 'Zeitquelle prüfen (w32tm /query /status). Clients synchronisieren mit der Domäne, der PDC-Emulator mit einer externen Quelle. Mehr als 5 Minuten Abweichung bricht Kerberos.'; Doku = 'Time' }
    @{ Id = 'L13'; Bereich = 'Domäne';     Pruefung = 'Kerberos-Fehler (doppelte SPN, falsches Kennwort am Dienst, Verschlüsselung)'; Rolle = 'Alle'; Gelb = 1; Rot = 10
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-Security-Kerberos'); I = @(3, 4) }, @{ L = 'System'; P = @('Microsoft-Windows-Kerberos-Key-Distribution-Center'); I = @(11, 14, 16, 26, 27, 42) }); G = @()
       Empfehlung = 'Beispiel lesen: doppelte SPN mit setspn -X finden, Dienstkonten-Kennwörter und Verschlüsselungstypen (RC4/AES) prüfen.'; Doku = 'Kerberos' }
    @{ Id = 'L14'; Bereich = 'Netzwerk';   Pruefung = 'Namensauflösung schlägt fehl (DNS-Client)'; Rolle = 'Alle'; Gelb = 30; Rot = 300
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-DNS-Client'); I = @(1014) }); G = @(0)
       Empfehlung = 'DNS-Server des Computers prüfen; die häufigsten Namen zeigen, welche Adresse nicht aufgelöst wird (alte Server, Tippfehler in Verknüpfungen, Schadsoftware).'; Doku = 'Dns' }
    @{ Id = 'L15'; Bereich = 'Sicherheit'; Pruefung = 'Fehlgeschlagene Anmeldungen'; Rolle = 'Alle'; Gelb = 20; Rot = 200
       Q = @(@{ L = 'Security'; P = @('Microsoft-Windows-Security-Auditing'); I = @(4625) }); G = @(5, 19)
       Empfehlung = 'Konten und Quell-Adressen prüfen. Viele Versuche von einer Adresse oder auf "Administrator": möglicher Angriff - Quelle sperren, RDP nie direkt ins Internet, Kontosperrung aktivieren.'; Doku = 'Audit:4625' }
    @{ Id = 'L16'; Bereich = 'Sicherheit'; Pruefung = 'Kontosperrungen'; Rolle = 'DC'; Gelb = 1; Rot = 10
       Q = @(@{ L = 'Security'; P = @('Microsoft-Windows-Security-Auditing'); I = @(4740) }); G = @(0, 1)
       Empfehlung = 'Gesperrtes Konto und Aufrufer-Computer prüfen: häufig alte Kennwörter in Laufwerkszuordnungen, Handys (Mail) oder geplanten Aufgaben.'; Doku = 'Audit:4740' }
    @{ Id = 'L17'; Bereich = 'Sicherheit'; Pruefung = 'Ereignisprotokoll gelöscht'; Rolle = 'Alle'; Gelb = 1; Rot = 1
       Q = @(@{ L = 'Security'; P = @('Microsoft-Windows-Eventlog'); I = @(1102) }, @{ L = 'System'; P = @('Microsoft-Windows-Eventlog'); I = @(104) }); G = @()
       Empfehlung = 'Klären, wer und warum das Protokoll gelöscht hat. Ohne Erklärung als Sicherheitsvorfall behandeln (Angreifer verwischen so Spuren).'; Doku = 'Audit:1102' }
    @{ Id = 'L18'; Bereich = 'Sicherheit'; Pruefung = 'Neuer Dienst installiert'; Rolle = 'Alle'; Gelb = 1; Rot = 0
       Q = @(@{ L = 'System'; P = @('Service Control Manager'); I = @(7045) }); G = @(0); O = $true
       Empfehlung = 'Dienstnamen prüfen: zu erwarten bei Software-Installationen und Updates. Unbekannte Namen oder Pfade in TEMP/AppData genau ansehen.'; Doku = 'Services' }
    @{ Id = 'L19'; Bereich = 'Sicherheit'; Pruefung = 'Mitglieder von Sicherheitsgruppen geändert'; Rolle = 'DC'; Gelb = 1; Rot = 0
       Q = @(@{ L = 'Security'; P = @('Microsoft-Windows-Security-Auditing'); I = @(4728, 4732, 4756) }); G = @(2, 0)
       Empfehlung = 'Änderungen an Domänen-Admins, Administratoren, Organisations-Admins besonders prüfen: war das geplant?'; Doku = 'Audit:4728' }
    @{ Id = 'L20'; Bereich = 'Sicherheit'; Pruefung = 'Neue Benutzerkonten angelegt'; Rolle = 'Alle'; Gelb = 0; Rot = 0
       Q = @(@{ L = 'Security'; P = @('Microsoft-Windows-Security-Auditing'); I = @(4720) }); G = @(0)
       Empfehlung = 'Zur Information: neu angelegte Konten mit den Aufträgen abgleichen. Lokale Konten auf Arbeitsstationen sind ungewöhnlich.'; Doku = 'Audit:4720' }
    @{ Id = 'L21'; Bereich = 'Virenschutz'; Pruefung = 'Schadsoftware gefunden (Microsoft Defender)'; Rolle = 'Alle'; Gelb = 1; Rot = 1
       Q = @(@{ L = 'Microsoft-Windows-Windows Defender/Operational'; P = @(); I = @(1006, 1009, 1015, 1116, 1117, 1118, 1119) }); G = @(7); M = $true
       Empfehlung = 'Fund und Aktion im Defender-Verlauf prüfen. Nicht entfernte Funde sofort bereinigen, Herkunft klären (Benutzer, Mail, USB-Stick).'; Doku = 'Defender' }
    @{ Id = 'L22'; Bereich = 'Virenschutz'; Pruefung = 'Echtzeitschutz oder Defender ausgeschaltet'; Rolle = 'Alle'; Gelb = 1; Rot = 3
       Q = @(@{ L = 'Microsoft-Windows-Windows Defender/Operational'; P = @(); I = @(3002, 5001, 5008, 5010, 5012) }); G = @(); A = $true
       Empfehlung = 'Defender-Status prüfen (Get-MpComputerStatus). Abgeschalteter Echtzeitschutz ohne anderen Virenschutz ist kritisch.'; Doku = 'Defender' }
    @{ Id = 'L23'; Bereich = 'Sicherheit'; Pruefung = 'Verdächtige PowerShell-Skripte (automatisch protokolliert)'; Rolle = 'Alle'; Gelb = 1; Rot = 20
       Q = @(@{ L = 'Microsoft-Windows-PowerShell/Operational'; P = @(); I = @(4104); V = @(3) }); G = @(); S = $true
       Empfehlung = 'PowerShell markiert Skriptblöcke mit verdächtigen Befehlen als Warnung, auch harmlose. Skripte dieses Toolkits zählen hier nicht mit. Beispiel und Datei prüfen: Verwaltungsskripte anderer Programme sind oft harmlos, verschleierte Befehle nicht.'; Doku = 'PsLog' }
    @{ Id = 'L24'; Bereich = 'Fernzugriff'; Pruefung = 'Remotedesktop-Anmeldungen'; Rolle = 'Alle'; Gelb = 0; Rot = 0
       Q = @(@{ L = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; P = @(); I = @(21, 25) }); G = @(0, 2)
       Empfehlung = 'Zur Information: wer sich per Remotedesktop angemeldet hat und von welcher Adresse. Unbekannte Konten oder externe Adressen prüfen.'; Doku = 'Rdp' }
    @{ Id = 'L25'; Bereich = 'Ressourcen'; Pruefung = 'Arbeitsspeicher knapp'; Rolle = 'Alle'; Gelb = 1; Rot = 5
       Q = @(@{ L = 'System'; P = @('Microsoft-Windows-Resource-Exhaustion-Detector'); I = @(2004) }); G = @()
       Empfehlung = 'Programm mit hohem Speicherverbrauch im Beispiel ermitteln, Arbeitsspeicher aufrüsten oder Auslagerungsdatei prüfen.'; Doku = '' }
    @{ Id = 'L26'; Bereich = 'Ressourcen'; Pruefung = 'Datenträger fast voll (Freigaben)'; Rolle = 'Server'; Gelb = 1; Rot = 10
       Q = @(@{ L = 'System'; P = @('srv'); I = @(2013) }); G = @()
       Empfehlung = 'Speicherplatz freigeben oder erweitern; alte Sicherungen, Profile und Protokolle aufräumen.'; Doku = '' }
    @{ Id = 'L27'; Bereich = 'Netzwerk';   Pruefung = 'TLS/Schannel-Fehler'; Rolle = 'Alle'; Gelb = 50; Rot = 500
       Q = @(@{ L = 'System'; P = @('Schannel'); I = @(36871, 36874, 36887, 36888) }); G = @()
       Empfehlung = 'Meist alte Gegenstellen mit veralteten TLS-Versionen oder abgelaufene Zertifikate. Nur bei hoher Anzahl oder Störungen genauer prüfen.'; Doku = '' }
    @{ Id = 'L28'; Bereich = 'Netzwerk';   Pruefung = 'Zugriffe mit SMB1 (veraltet, unsicher)'; Rolle = 'Server'; Gelb = 1; Rot = 0
       Q = @(@{ L = 'Microsoft-Windows-SMBServer/Audit'; P = @(); I = @(3000) }); G = @(0)
       Empfehlung = 'Gerät mit SMB1 (oft alte Scanner/NAS) aktualisieren oder ersetzen, danach SMB1 abschalten.'; Doku = 'Smb1' }
    @{ Id = 'L29'; Bereich = 'Virenschutz'; Pruefung = 'Signatur-Update von Defender fehlgeschlagen'; Rolle = 'Alle'; Gelb = 1; Rot = 0
       Q = @(@{ L = 'Microsoft-Windows-Windows Defender/Operational'; P = @(); I = @(2001, 2003, 2006) }); G = @(); A = $true
       Empfehlung = 'Kommt einzeln vor, zum Beispiel ohne Internet. Häuft es sich: Updatequelle prüfen. Werden die Signaturen zu alt, meldet das die Sicherheitsampel.'; Doku = 'Defender' }
    @{ Id = 'L30'; Bereich = 'Active Directory'; Pruefung = 'AD-Replikation gestört'; Rolle = 'DC'; Gelb = 1; Rot = 1
       Q = @(@{ L = 'Directory Service'; P = @(); I = @(1311, 1388, 1925, 1988, 2042, 2087, 2088, 2092) }); G = @()
       Empfehlung = 'repadmin /replsummary und dcdiag ausführen. 2042 (Tombstone überschritten) und 1988 (veraltete Objekte) sofort beheben.'; Doku = 'AdRepl' }
    @{ Id = 'L31'; Bereich = 'Active Directory'; Pruefung = 'SYSVOL-Replikation (DFSR) gestört'; Rolle = 'DC'; Gelb = 1; Rot = 1
       Q = @(@{ L = 'DFS Replication'; P = @(); I = @(2213, 4012, 5002, 5008, 5014) }); G = @()
       Empfehlung = '2213: Replikation per wmic-Befehl aus dem Ereignis fortsetzen. 4012: Server zu lange getrennt - SYSVOL autoritativ/nicht autoritativ neu synchronisieren.'; Doku = 'Dfsr' }
    @{ Id = 'L32'; Bereich = 'Active Directory'; Pruefung = 'DNS-Server-Fehler'; Rolle = 'DC'; Gelb = 1; Rot = 5
       Q = @(@{ L = 'DNS Server'; P = @(); I = @(4000, 4004, 4013, 4015, 4016) }); G = @()
       Empfehlung = 'AD-integrierte Zonen und Replikation prüfen (dcdiag /test:dns). 4013 kurz nach dem Start ist normal, wenn es danach nicht wiederkehrt.'; Doku = 'Dns' }
    @{ Id = 'L33'; Bereich = 'Active Directory'; Pruefung = 'SYSVOL/NETLOGON-Freigabe fehlt'; Rolle = 'DC'; Gelb = 1; Rot = 1
       Q = @(@{ L = 'System'; P = @('NETLOGON'); I = @(5706) }, @{ L = 'DFS Replication'; P = @(); I = @(4614) }); G = @()
       Empfehlung = 'Ohne SYSVOL greifen keine Gruppenrichtlinien. Freigaben mit net share prüfen und DFSR-Status klären.'; Doku = 'Sysvol' }
    @{ Id = 'L34'; Bereich = 'Sicherheit'; Pruefung = 'Sicherheitsprotokoll voll / Überwachung verworfen'; Rolle = 'Alle'; Gelb = 1; Rot = 0
       Q = @(@{ L = 'Security'; P = @('Microsoft-Windows-Eventlog'); I = @(1101, 1104) }); G = @()
       Empfehlung = 'Größe des Sicherheitsprotokolls erhöhen (DC: mind. 1 GB) und "Ereignisse bei Bedarf überschreiben" einstellen.'; Doku = 'LogSize' }
)

function Get-DULogAnalysisSettings([hashtable]$Config) {
    $s = @{ Days = 7; MaxEvents = 500; TopErrors = 10; TopYellow = 50; Disabled = @(); Thresholds = @{}; MinLogDays = 7; Intrusion = $true; DhcpDns = $true; KnownAddresses = @() }
    if ($Config -and $Config.LogAnalysis) { foreach ($k in @($Config.LogAnalysis.Keys)) { $s[$k] = $Config.LogAnalysis[$k] } }
    $s
}

function Get-DULogRule {
    <#
    .SYNOPSIS  Regelkatalog der Loganalyse (Id, Bereich, Prüfung, Protokolle/Ereignisse, Schwellen Gelb/Rot), mit eigenen Schwellen aus LogAnalysis.Thresholds.
    .EXAMPLE   Get-DULogRule | Format-Table Id, Bereich, Pruefung, Ereignisse, Gelb, Rot -AutoSize
    #>
    [CmdletBinding()] param([string]$ConfigPath, [hashtable]$Config)
    $set = Get-DULogAnalysisSettings $(if ($Config -or $ConfigPath) { Get-DUConfigOrDefault $Config $ConfigPath } else { $null })
    foreach ($r in $script:DULogRules) {
        $t = Get-DULogThreshold $r $set
        [pscustomobject]@{ Id = $r.Id; Bereich = $r.Bereich; Pruefung = $r.Pruefung; Rolle = $r.Rolle; Gelb = $t[0]; Rot = $t[1]; Aktiv = (@($set.Disabled) -notcontains $r.Id)
                           Ereignisse = (@($r.Q | ForEach-Object { "$($_.L): $(@($_.I) -join ',')" }) -join ' | '); Empfehlung = $r.Empfehlung; Doku = (Resolve-DULogDoc $r.Doku) }
    }
}

function Get-DULogThreshold($Rule, [hashtable]$Settings) {
    $g = [int]$Rule.Gelb; $r = [int]$Rule.Rot
    if ($Settings -and $Settings.Thresholds -and $Settings.Thresholds[$Rule.Id]) { $t = @($Settings.Thresholds[$Rule.Id]); if ($t.Count -ge 1) { $g = [int]$t[0] }; if ($t.Count -ge 2) { $r = [int]$t[1] } }
    , @($g, $r)
}

function Resolve-DULogDoc([string]$Key) {
    if (-not $Key) { return '' }
    if ($Key -like 'Audit:*') { return ($script:DULogDocs.Audit -f $Key.Substring(6)) }
    if ($script:DULogDocs.ContainsKey($Key)) { return $script:DULogDocs[$Key] }
    $Key
}

# Läuft auf dem Zielcomputer (lokal oder per WinRM). Liefert je Regel Anzahl, Zeitraum, Aufschlüsselung und ein Beispiel, dazu die häufigsten Fehler.
$script:DULogBlock = {
    param([object[]]$Rules, [int]$Days, [int]$Max, [int]$TopN, [string]$PsBlock, [hashtable]$Known, [string]$Origin, [string[]]$Proof, [string]$Threat)
    $since = (Get-Date).AddDays(-$Days)
    # Meiste Ereignisse innerhalb von 7 Tagen (Zeiten aufsteigend). Je Woche werden bis zu $Max Ereignisse gelesen: Ist die Liste voll, liegt deshalb mindestens eine Woche bei $Max.
    $weeks = [int][math]::Ceiling([math]::Max($Days, 1) / 7); $room = $Max * $weeks
    $peak = { param([object[]]$Times) $j = 0; $best = 0; for ($i = 0; $i -lt $Times.Count; $i++) { while (($Times[$i] - $Times[$j]).TotalDays -gt 7) { $j++ }; if ($i - $j + 1 -gt $best) { $best = $i - $j + 1 } }; $best }
    # Virenschutz jetzt: on, off, other (anderes Produkt aktiv) oder leer (nicht ermittelbar)
    $avNow = {
        #<AV-ERKENNUNG>#
        $mp = $null; try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
        if ($mp -and $mp.RealTimeProtectionEnabled -eq $true) { return 'on' }
        $f = @(& $avScan $mp | Where-Object { $_ -and $_ -notmatch '\bDefender\b|\(Dienst beendet\)|\(nur Filtertreiber erkannt\)' })
        if ($f.Count) { return "other:$($f -join ', ')" }
        if ($mp) { 'off' }
    }; $av = $null
    $pt = 1; $osName = ''
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop; $pt = [int]$os.ProductType; $osName = [string]$os.Caption } catch { try { $os = Get-WmiObject Win32_OperatingSystem; $pt = [int]$os.ProductType; $osName = [string]$os.Caption } catch { } }
    $logOk = @{}
    $hasLog = { param($n) if (-not $logOk.ContainsKey($n)) { $logOk[$n] = $false; try { $l = Get-WinEvent -ListLog $n -ErrorAction Stop; $logOk[$n] = [bool]$l.IsEnabled -or [long]$l.RecordCount -gt 0 } catch { } }; $logOk[$n] }
    $short = { param($m) if (-not $m) { return '' }; $t = (([string]$m) -replace '\s+', ' ').Trim(); if ($t.Length -gt 400) { $t = $t.Substring(0, 400) + ' …' }; $t }
    $covered = @{}
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in $Rules) {
        $role = [string]$r.Rolle
        if (($role -eq 'DC' -and $pt -ne 2) -or ($role -eq 'Server' -and $pt -eq 1) -or ($role -eq 'Client' -and $pt -ne 1)) { $out.Add([pscustomobject]@{ Id = $r.Id; State = 'skip'; Count = 0 }); continue }
        $ev = New-Object System.Collections.Generic.List[object]; $state = 'nolog'; $err = ''; $capped = $false; $scripts = ''; $total = 0
        foreach ($q in @($r.Q)) {
            foreach ($i in @($q.I)) { foreach ($p in @($q.P)) { $covered["$p|$i"] = $true }; if (-not @($q.P).Count) { $covered["*$($q.L)|$i"] = $true } }
            if (-not (& $hasLog $q.L)) { continue }
            if ($state -eq 'nolog') { $state = 'ok' }
            $fh = @{ LogName = [string]$q.L; StartTime = $since; Id = @($q.I | ForEach-Object { [int]$_ }) }
            if (@($q.P).Count) { $fh.ProviderName = @($q.P | ForEach-Object { [string]$_ }) }
            if ($q.V -and @($q.V).Count) { $fh.Level = @($q.V | ForEach-Object { [int]$_ }) }
            try {
                # Regel L23: ganze Skripte mit Prüfsumme statt einzelner Ereignisse, mehr Ereignisse, damit viele gleiche nichts verdecken
                if ($r.S -and $PsBlock) { $x = & ([scriptblock]::Create($PsBlock)) $since ([math]::Max($room, 5000)) '' 400 $Known; $scripts = [string]$x.Json; $total = [int]$x.Total; continue }
                $e = @(Get-WinEvent -FilterHashtable $fh -MaxEvents $room -ErrorAction Stop)
                if ($e.Count -ge $room) { $capped = $true }
                foreach ($x in $e) { $ev.Add($x) }
            } catch {
                $fq = [string]$_.FullyQualifiedErrorId
                if ($fq -notlike 'NoMatchingEventsFound*' -and $fq -notlike 'NoMatchingProvidersFound*' -and $_.Exception.Message -notmatch 'No events were found|Es wurden keine Ereignisse gefunden|keine Ereignisse') { $state = 'error'; $err = $_.Exception.Message }
            }
        }
        # Regel L18: neue Dienste, deren Datei nachweislich von Ninite stammt, getrennt zählen (Zeile L87). Höchstens 60 prüfen, der Rest zählt normal
        $own = ''
        if ($r.O -and $Origin -and $ev.Count) {
            $maker = & ([scriptblock]::Create($Origin)); $rest = New-Object System.Collections.Generic.List[object]; $mine = New-Object System.Collections.Generic.List[object]; $lines = @(); $nm = @(); $i = 0
            foreach ($x in $ev) {
                $m = $null; if ($i++ -lt 60 -and $x.Properties.Count -gt 1) { try { $m = & $maker ([string]$x.Properties[1].Value) $x.TimeCreated ([string]$x.Properties[0].Value).Trim() $Proof } catch { } }
                if ($m) { $mine.Add($x); $lines += [string]$m.l; $nm += "$([string]$x.Properties[0].Value) ($($m.n))" } else { $rest.Add($x) }
            }
            $ev = $rest
            if ($mine.Count) { $t = @($mine | Sort-Object TimeCreated); $own = ConvertTo-Json -Compress -InputObject @{ Count = $mine.Count; First = $t[0].TimeCreated.ToString('o'); Last = $t[-1].TimeCreated.ToString('o'); Names = (@($nm | Select-Object -Unique | Select-Object -First 5) -join ', '); Path = (& $short ([string]$t[-1].Properties[1].Value)); Agent = [int]($nm -like '*(Ninite Agent)').Count; Lines = $lines } }
        }
        # Regel L21: Funde, deren Bereinigung das Protokoll belegt, getrennt zählen (Zeile L86). Ohne Prüfung zählt alles als Fund
        if ($r.M -and $Threat -and $ev.Count) {
            try {
                $c = & ([scriptblock]::Create($Threat)) $ev.ToArray()
                if ($c.Clean.Count) {
                    $rest = New-Object System.Collections.Generic.List[object]; foreach ($x in @($c.Bad)) { $rest.Add($x) }
                    $t = @($c.Clean | Sort-Object TimeCreated); $ev = $rest
                    $own = ConvertTo-Json -Compress -InputObject @{ Kind = 'clean'; Count = [int]$c.CleanFinds; First = $t[0].TimeCreated.ToString('o'); Last = $t[-1].TimeCreated.ToString('o'); Names = (@($c.Names | Select-Object -First 5) -join ', '); Path = (& $short $c.Path) }
                }
            } catch { }
        }
        if ($r.A -and $ev.Count -and $null -eq $av) { $av = ''; try { $av = [string](& $avNow) } catch { } }
        $o = [ordered]@{ Id = $r.Id; Peak = 0; Av = $(if ($r.A) { [string]$av } else { '' }); Own = $own; State = $state; Count = $ev.Count + $total; Capped = $capped; First = $null; Last = $null; Top = @(); Sample = ''; Error = $err; Scripts = $scripts }
        if ($ev.Count) {
            $sorted = @($ev | Sort-Object TimeCreated)
            $o.Peak = & $peak @($sorted | ForEach-Object { $_.TimeCreated })
            $o.First = $sorted[0].TimeCreated; $o.Last = $sorted[-1].TimeCreated
            $msg = ''; try { $msg = $sorted[-1].Message } catch { }
            if (-not $msg) { $msg = "Ereignis $($sorted[-1].Id) ($($sorted[-1].ProviderName)): " + (@($sorted[-1].Properties | Select-Object -First 6 | ForEach-Object { [string]$_.Value }) -join ' | ') }
            $o.Sample = & $short $msg
            if (@($r.G).Count) {
                # foreach statt ForEach-Object: Windows protokolliert sonst je Ereignis einen eigenen Skriptblock als verdächtig (4104)
                $names = @(foreach ($x in $ev) {
                        @(foreach ($i in @($r.G)) { $v = ''; try { if ($x.Properties.Count -gt [int]$i) { $v = ([string]$x.Properties[[int]$i].Value).Trim() } } catch { }; if ($v -and $v -ne '-') { $v } }) -join ' / '
                    })
                $o.Top = @($names | Where-Object { $_ } | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count))" })
            }
        }
        $out.Add([pscustomobject]$o)
    }
    # Reichweite der wichtigsten Protokolle (zu kleine Protokolle verlieren Ereignisse, bevor jemand hinsieht)
    $logs = foreach ($n in 'System', 'Security', 'Application') {
        $i = [ordered]@{ Name = $n; MaxMB = $null; Records = $null; Oldest = $null; Enabled = $null }
        try { $l = Get-WinEvent -ListLog $n -ErrorAction Stop; $i.MaxMB = [math]::Round($l.MaximumSizeInBytes / 1MB); $i.Records = $l.RecordCount; $i.Enabled = $l.IsEnabled } catch { }
        try { $i.Oldest = @(Get-WinEvent -LogName $n -Oldest -MaxEvents 1 -ErrorAction Stop)[0].TimeCreated } catch { }
        [pscustomobject]$i
    }
    # Häufigste Fehler (Kritisch/Fehler aus System und Anwendung), die keine Regel abdeckt
    $top = @()
    if ($TopN -gt 0) {
        $all = @(); foreach ($n in 'System', 'Application') { try { $all += @(Get-WinEvent -FilterHashtable @{ LogName = $n; Level = 1, 2; StartTime = $since } -MaxEvents 3000 -ErrorAction Stop) } catch { } }
        $top = @($all | Where-Object { -not $covered.ContainsKey("$($_.ProviderName)|$($_.Id)") -and -not $covered.ContainsKey("*$($_.LogName)|$($_.Id)") } | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First $TopN | ForEach-Object {
                $l = @($_.Group | Sort-Object TimeCreated)
                $m = ''; try { $m = $l[-1].Message } catch { }
                [pscustomobject]@{ Log = [string]$l[-1].LogName; Provider = [string]$l[-1].ProviderName; EventId = [int]$l[-1].Id; Count = $_.Count; Peak = (& $peak @($l | ForEach-Object { $_.TimeCreated })); First = $l[0].TimeCreated; Last = $l[-1].TimeCreated; Sample = (& $short $m) }
            })
    }
    [pscustomobject]@{ Name = $(if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { [Environment]::MachineName }); ProductType = $pt; Os = $osName; Days = $Days; Collected = (Get-Date); Rules = $out.ToArray(); Logs = @($logs); Top = $top }
}

function Get-DULogAnalysisFindings {
    <# Bewertet die gesammelten Protokolldaten (testbar, -Now fest). Eine Zeile je auffälliger Regel, je häufigem Fehler und je Hinweis zur Protokollgröße. #>
    param([object[]]$Data, [hashtable]$Settings, [datetime]$Now = (Get-Date))
    if (-not $Settings) { $Settings = Get-DULogAnalysisSettings $null }
    $byId = @{}; foreach ($r in $script:DULogRules) { $byId[$r.Id] = $r }
    $fmt = { param($t) if ($t) { try { ([datetime]$t).ToString('dd.MM.yyyy HH:mm') } catch { [string]$t } } else { '' } }
    foreach ($d in @($Data)) {
        $pc = ([string]$d.Name).ToUpper()
        $R = { param($id, $area, $check, $amp, $cnt, $range, $det, $smp, $rec, $doc) [pscustomobject]@{ Computer = $pc; Ampel = $amp; Bereich = $area; Pruefung = $check; Anzahl = $cnt; Zeitraum = $range; Details = [string]$det; Beispiel = [string]$smp; Empfehlung = [string]$rec; Doku = [string]$doc; Id = $id } }
        if ($d.Error) { & $R 'L00' 'Erreichbarkeit' 'Protokolle lesen' 'Gelb' 0 '' $d.Error '' 'WinRM und Adminrechte prüfen (Einrichtung > Clientprüfung).' ''; continue }
        $days = [int]$d.Days; if ($days -lt 1) { $days = [int]$Settings.Days }
        $role = switch ([int]$d.ProductType) { 2 { 'Domänencontroller' } 3 { 'Server' } default { 'Arbeitsstation' } }
        $rows = New-Object System.Collections.Generic.List[object]
        $errs = @()
        foreach ($x in @($d.Rules)) {
            $rule = $byId[[string]$x.Id]; if (-not $rule) { continue }
            if ([string]$x.State -eq 'error') { $errs += "$($x.Id): $($x.Error)" }
            if ($x.PSObject.Properties['Own'] -and [string]$x.Own) {
                $w = [string]$x.Own | ConvertFrom-Json
                if ($w.PSObject.Properties['Kind'] -and [string]$w.Kind -eq 'clean') {
                    # Regel L21: nachweislich bereinigte Funde nur als Hinweis L86
                    $rows.Add((& $R 'L86' $rule.Bereich 'Schadsoftware gefunden und bereinigt (nicht gewertet)' 'Info' "$([int]$w.Count)" "$(& $fmt $w.First) - $(& $fmt $w.Last)" ([string]$w.Names) ([string]$w.Path) 'Laut Protokoll hat Microsoft Defender jede Fundstelle gesäubert, in Quarantäne verschoben oder entfernt. Herkunft klären (Mail, Download, USB-Stick), vor allem wenn es öfter vorkommt.' (Resolve-DULogDoc $rule.Doku)))
                } else {
                # Regel L18: Dienste, deren Datei nachweislich von Ninite stammt, nur als Hinweis L87
                Add-DUOriginProof $pc @($w.Lines)
                $rows.Add((& $R 'L87' $rule.Bereich 'Neue Dienste von Ninite (nicht gewertet)' 'Info' "$([int]$w.Count)" "$(& $fmt $w.First) - $(& $fmt $w.Last)" ([string]$w.Names) ([string]$w.Path) "$(if ([int]$w.Agent) { 'Der Ninite Agent erlaubt Fernverwaltung: Er muss zu eurem Ninite-Konto gehören.' } else { 'Nichts zu tun.' }) Erkannt an der gültigen Signatur des Herstellers, nicht am Namen." (Resolve-DULogDoc $rule.Doku)))
                }
            }
            $n = [int]$x.Count; if ($n -le 0) { continue }
            $pk = if ($x.PSObject.Properties['Peak'] -and [int]$x.Peak -gt 0) { [int]$x.Peak } else { $n }
            if ($x.PSObject.Properties['Scripts'] -and [string]$x.Scripts) {
                # Regel L23: eigene Skripte (gleiche Prüfsumme) als Hinweis L89, nur der Rest zählt
                $sp = Split-DUPsScript ([string]$x.Scripts) $pc; $plus = $(if ($sp.Capped) { '+' })
                $span = { param($l) $a = @($l | ForEach-Object { [datetime]$_.First } | Sort-Object); $b = @($l | ForEach-Object { [datetime]$_.Last } | Sort-Object); "$(& $fmt $a[0]) - $(& $fmt $b[-1])" }
                if ($sp.OwnCount) { $rows.Add((& $R 'L89' $rule.Bereich 'PowerShell-Skripte dieses Toolkits (nicht gewertet)' 'Info' "$($sp.OwnCount)$plus" (& $span $sp.Own) "$($sp.Own.Count) verschiedene Skripte, am vollständigen Inhalt erkannt" $sp.Own[0].Sample 'Nichts zu tun. Windows markiert auch die Prüfungen dieses Toolkits. Ein verändertes Skript zählt nicht als eigenes.' (Resolve-DULogDoc $rule.Doku))) }
                if ($sp.WinCount) { $rows.Add((& $R 'L88' $rule.Bereich 'PowerShell-Skripte von Windows selbst (nicht gewertet)' 'Info' "$($sp.WinCount)$plus" (& $span $sp.Win) "$($sp.Win.Count) verschiedene Skripte, mit den signierten Windows-Modulen verglichen" $sp.Win[0].Sample 'Nichts zu tun. PowerShell erzeugt sie beim Laden von Windows-Modulen, z. B. für Netzwerk, Firewall und Freigaben.' (Resolve-DULogDoc $rule.Doku))) }
                $n = [int]$sp.OtherCount; if ($n -le 0) { continue }
                $t = Get-DULogThreshold $rule $Settings; $amp = 'Info'
                # schlimmste Woche je Skript, zusammengezählt: eher zu hoch als zu niedrig. Was über die Liste hinausgeht, zählt voll
                $pk = $n - [int]$sp.OtherPeakLess
                if ($t[1] -gt 0 -and $pk -ge $t[1]) { $amp = 'Rot' } elseif ($t[0] -gt 0 -and $pk -ge $t[0]) { $amp = 'Gelb' }
                $det = @($sp.Other | Group-Object { if ([string]$_.Path) { [string]$_.Path } else { 'ohne Datei' } } | ForEach-Object { $c = 0; foreach ($y in $_.Group) { $c += [int]$y.N }; [pscustomobject]@{ T = "$($_.Name) ($c)"; C = $c } } | Sort-Object C -Descending | Select-Object -First 5 | ForEach-Object { $_.T }) -join ', '
                $rows.Add((& $R $rule.Id $rule.Bereich $rule.Pruefung $amp "$n$plus" $(if ($sp.Other) { & $span $sp.Other } else { '' }) $det $(if ($sp.Other) { [string]$sp.Other[0].Sample } else { '' }) $rule.Empfehlung (Resolve-DULogDoc $rule.Doku)))
                continue
            }
            $t = Get-DULogThreshold $rule $Settings
            $amp = 'Info'
            if ($t[1] -gt 0 -and $pk -ge $t[1]) { $amp = 'Rot' } elseif ($t[0] -gt 0 -and $pk -ge $t[0]) { $amp = 'Gelb' }
            $det = @($x.Top) -join ', '
            # Hätte die Summe für eine höhere Stufe gereicht, steht der Grund daneben
            if ($pk -lt $n -and (($t[1] -gt 0 -and $n -ge $t[1] -and $amp -ne 'Rot') -or ($t[0] -gt 0 -and $n -ge $t[0] -and $amp -eq 'Info'))) { $det = "höchstens $pk in 7 Tagen (rot ab $($t[1]))$(if ($det) { "; $det" })" }
            if ($x.PSObject.Properties['Av'] -and [string]$x.Av) {
                $a = [string]$x.Av; $other = $a -like 'other:*'
                if ($rule.Id -eq 'L22') {
                    if ($a -eq 'off') { $amp = 'Rot'; $det = 'Echtzeitschutz ist jetzt aus, kein anderer Virenschutz aktiv' }
                    elseif ($other) { if ($amp -eq 'Rot') { $amp = 'Gelb' }; $det = "anderer Virenschutz aktiv: $($a.Substring(6))" }
                    elseif ($a -eq 'on') { $det = "Echtzeitschutz ist jetzt an$(if ($det) { "; $det" })" }
                } elseif ($other) { $amp = 'Info'; $det = "nicht gewertet, anderer Virenschutz aktiv: $($a.Substring(6))" }
            }
            $cnt = "$n$(if ($x.Capped) { '+' })"
            $range = if ($x.First) { "$(& $fmt $x.First) - $(& $fmt $x.Last)" } else { '' }
            $rows.Add((& $R $rule.Id $rule.Bereich $rule.Pruefung $amp $cnt $range $det $x.Sample $rule.Empfehlung (Resolve-DULogDoc $rule.Doku)))
        }
        # Reichweite: reicht das Protokoll nicht über den Zeitraum zurück, fehlen Ereignisse
        foreach ($l in @($d.Logs)) {
            if (-not $l -or -not $l.Oldest) { continue }
            $back = ($Now - [datetime]$l.Oldest).TotalDays
            $need = [math]::Min($days, [int]$Settings.MinLogDays)
            if ($back -lt $need - 0.5) {
                $rows.Add((& $R 'L90' 'Protokolle' "Protokoll $($l.Name) zu klein" 'Gelb' '' "seit $(& $fmt $l.Oldest)" "reicht nur $([math]::Round($back, 1)) Tage zurück (Größe $($l.MaxMB) MB, $($l.Records) Einträge)" '' "Maximale Größe des Protokolls $($l.Name) erhöhen (Server/DC: Sicherheit mind. 1 GB, System/Anwendung 256 MB), damit Vorfälle nachvollziehbar bleiben." (Resolve-DULogDoc 'LogSize')))
            }
        }
        foreach ($tp in @($d.Top)) {
            if (-not $tp) { continue }
            $pk = if ($tp.PSObject.Properties['Peak'] -and [int]$tp.Peak -gt 0) { [int]$tp.Peak } else { [int]$tp.Count }
            $amp = if ($pk -ge [int]$Settings.TopYellow) { 'Gelb' } else { 'Info' }
            $rows.Add((& $R 'L99' 'Häufige Fehler' "$($tp.Provider) / Ereignis $($tp.EventId) ($($tp.Log))" $amp "$($tp.Count)" "$(& $fmt $tp.First) - $(& $fmt $tp.Last)" '' $tp.Sample 'Häufig wiederkehrender Fehler ohne eigene Regel: Meldung lesen, Quelle und Ereignis-Id bei Microsoft bzw. dem Hersteller nachschlagen.' ''))
        }
        if ($errs) { $rows.Add((& $R 'L98' 'Protokolle' 'Nicht alle Protokolle lesbar' 'Info' '' '' ($errs -join '; ') '' 'Adminrechte prüfen; einzelne Protokolle können deaktiviert sein.' '')) }
        $red = @($rows | Where-Object Ampel -eq 'Rot').Count; $yel = @($rows | Where-Object Ampel -eq 'Gelb').Count
        $checked = @($d.Rules | Where-Object { [string]$_.State -in 'ok', 'error' }).Count
        & $R 'L00' 'Information' 'Zusammenfassung' 'Info' '' "letzte $days Tage" "$role$(if ($d.Os) { ", $($d.Os)" }), $checked Regeln geprüft, $red Rot, $yel Gelb" '' '' ''
        $order = @{ Rot = 0; Gelb = 1; Info = 2 }
        $rows | Sort-Object { $order[[string]$_.Ampel] }, Id
    }
}

function Get-DULogAnalysisCachePath([hashtable]$Config) { $WhatIfPreference = $false; $d = Join-Path (Get-DUVulnCacheDir $Config) 'LogAnalysis'; New-Item -ItemType Directory -Path $d -Force -WhatIf:$false | Out-Null; Join-Path $d 'letzte-analyse.json' }

function Get-DULogAnalysis {
    <#
    .SYNOPSIS  Loganalyse: Ereignisprotokolle (System, Anwendung, Sicherheit, Defender, PowerShell, AD/DNS/DFSR) von Arbeitsstationen und Servern
               nach festen Regeln auswerten - Datenträger, Abstürze, Dienste, Updates, Domäne, Anmeldungen, Schadsoftware, Replikation. Nur lesen.
               Dazu die Angriffsprüfung (Zeilen E..) und die Prüfung der DHCP-Server (D..), abschaltbar mit LogAnalysis.Intrusion bzw. LogAnalysis.DhcpDns.
    .PARAMETER ComputerName  Computer; ohne Angabe alle aktiven Windows-Computer aus dem AD (im Lokal-Update-Tool dieser Computer).
    .PARAMETER Days          Zeitraum in Tagen (Standard 7, LogAnalysis.Days).
    .PARAMETER Rule          Nur diese Regeln (Ids aus Get-DULogRule).
    .PARAMETER Cached        Ergebnis der letzten Analyse anzeigen (ohne neue Abfrage).
    .EXAMPLE   Get-DULogAnalysis -ComputerName DC01, PC02 -Days 3 | Where-Object Ampel -ne 'Info' | Format-Table Computer, Ampel, Pruefung, Anzahl, Details -AutoSize
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [ValidateRange(1, 90)][int]$Days, [string[]]$Rule, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [object[]]$Data)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DULogAnalysisSettings $cfg; $cp = Get-DULogAnalysisCachePath $cfg
    if ($Days) { $set.Days = $Days }
    if ($Cached) {
        if (-not (Test-Path $cp)) { throw 'Noch keine Loganalyse vorhanden: Get-DULogAnalysis ohne -Cached ausführen.' }
        $j = Get-Content $cp -Raw -Encoding UTF8 | ConvertFrom-Json
        $want = @($ComputerName | Where-Object { $_ } | ForEach-Object { ($_ -split '\.')[0].ToUpper() })
        foreach ($f in @($j.Findings)) { if ($want.Count -and $f.Computer -notin $want) { continue }; $f }
        return
    }
    $extra = @()
    if (-not $Data) {
        if (-not $ComputerName -and (Test-DULokal)) { $ComputerName = @($env:COMPUTERNAME) }
        if (-not $ComputerName) {
            $ComputerName = @(Get-DUAdWindowsComputer)
        }
        $rules = @($script:DULogRules | Where-Object { @($set.Disabled) -notcontains $_.Id -and (-not $Rule -or $Rule -contains $_.Id) })
        # nur serialisierbare Werte übergeben (WinRM)
        $ship = @($rules | ForEach-Object { @{ Id = $_.Id; Rolle = $_.Rolle; G = @($_.G); S = [bool]$_.S; O = [bool]$_.O; M = [bool]$_.M; A = [bool]$_.A; Q = @($_.Q | ForEach-Object { @{ L = $_.L; P = @($_.P); I = @($_.I); V = @($_.V | Where-Object { $_ }) } }) } })
        Write-DULog "Loganalyse: $(@($ComputerName).Count) Computer, $($set.Days) Tage, $($ship.Count) Regeln …"
        $Data = @(foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock (Add-DUAvDetection $script:DULogBlock) -ArgumentList (@(, $ship) + @([int]$set.Days, [int]$set.MaxEvents, [int]$set.TopErrors, $script:DUPsScriptBlock.ToString(), (Get-DUWinScriptKnown $ComputerName), $script:DUOriginBlock, [string[]]@(Get-DUOriginProof), $script:DUThreatBlock)) -Credential $Credential)) {
                if ($r.Ok -and $r.Data) { $r.Data } else { [pscustomobject]@{ Name = ($r.ComputerName -split '\.')[0]; Error = $(if ($r.Error) { [string]$r.Error } else { 'keine Daten' }) } } })
        # Angriffe von außen und DHCP-Server, nur auf erreichbaren Computern und nicht bei der Suche nach einzelnen Regeln
        $dead = @($Data | Where-Object { $_.Error } | ForEach-Object { ([string]$_.Name -split '\.')[0] })
        if (-not $Rule) { $extra = @(Get-DUExposureFindings -ComputerName @($ComputerName | Where-Object { ($_ -split '\.')[0] -notin $dead }) -Days $set.Days -Config $cfg -Settings $set -Credential $Credential) }
    }
    $find = @(Get-DULogAnalysisFindings -Data $Data -Settings $set)
    if ($extra) {
        # je Computer: Zusammenfassung, dann alles nach Dringlichkeit
        $order = @{ Rot = 0; Gelb = 1; Info = 2 }
        $find = @(foreach ($g in @($find + $extra | Group-Object Computer)) { $g.Group | Sort-Object { [int]($_.Id -ne 'L00') }, { $order[[string]$_.Ampel] }, { [int]($_.Id -notin 'E00', 'D01') }, Id })
    }
    $keep = @()
    if (Test-Path $cp) { try { $old = Get-Content $cp -Raw -Encoding UTF8 | ConvertFrom-Json; $now = @($find | ForEach-Object Computer | Sort-Object -Unique); $keep = @($old.Findings | Where-Object { $_.Computer -notin $now }) } catch { } }
    try { [pscustomobject]@{ Created = (Get-Date).ToString('o'); Days = $set.Days; Findings = @($keep + $find) } | ConvertTo-Json -Depth 4 | Set-Content -Path $cp -Encoding UTF8 -WhatIf:$false } catch { Write-DULog "Loganalyse speichern: $($_.Exception.Message)" 'WARN' }
    Write-DULog ("Loganalyse: {0} Computer, {1} Rot, {2} Gelb" -f @($Data).Count, @($find | Where-Object Ampel -eq 'Rot').Count, @($find | Where-Object Ampel -eq 'Gelb').Count)
    $find
}

# Läuft auf dem Zielcomputer: Ereignisse nach Protokoll, Id, Quelle, Ebene und Text suchen.
$script:DULogSearchBlock = {
    param([string[]]$Logs, [int[]]$Ids, [string[]]$Providers, [int[]]$Levels, [string]$Text, [int]$Hours, [int]$Max)
    $lv = @{ 1 = 'Kritisch'; 2 = 'Fehler'; 3 = 'Warnung'; 4 = 'Information'; 0 = 'Information'; 5 = 'Ausführlich' }
    $res = New-Object System.Collections.Generic.List[object]
    foreach ($l in $Logs) {
        $fh = @{ LogName = $l; StartTime = (Get-Date).AddHours(-$Hours) }
        if ($Ids) { $fh.Id = $Ids }; if ($Providers) { $fh.ProviderName = $Providers }; if ($Levels) { $fh.Level = $Levels }
        $scan = if ($Text) { [math]::Min($Max * 20, 20000) } else { $Max }
        try { $ev = @(Get-WinEvent -FilterHashtable $fh -MaxEvents $scan -ErrorAction Stop) } catch { continue }
        foreach ($e in $ev) {
            $m = ''; try { $m = [string]$e.Message } catch { }
            if (-not $m) { $m = @($e.Properties | Select-Object -First 6 | ForEach-Object { [string]$_.Value }) -join ' | ' }
            if ($Text -and $m.IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and ([string]$e.ProviderName).IndexOf($Text, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            $m = ($m -replace '\s+', ' ').Trim(); if ($m.Length -gt 600) { $m = $m.Substring(0, 600) + ' …' }
            $res.Add([pscustomobject]@{ Zeit = $e.TimeCreated; Protokoll = $l; Quelle = [string]$e.ProviderName; Id = [int]$e.Id; Ebene = $lv[[int]$e.Level]; Meldung = $m })
            if ($res.Count -ge $Max * @($Logs).Count) { break }
        }
    }
    @($res | Sort-Object Zeit -Descending | Select-Object -First $Max)
}

function Search-DUEventLog {
    <#
    .SYNOPSIS  Ereignisse auf einem oder mehreren Computern suchen (Protokoll, Ereignis-Id, Quelle, Ebene, Text). Nur lesen.
    .PARAMETER LogName  Protokolle (Standard System und Application), z. B. Security, 'Microsoft-Windows-Windows Defender/Operational'.
    .PARAMETER Level    Kritisch, Fehler, Warnung, Information.
    .PARAMETER Text     Teiltext in Meldung oder Quelle (ohne Groß-/Kleinschreibung).
    .EXAMPLE   Search-DUEventLog -ComputerName DC01 -LogName Security -Id 4740 -Hours 48
    .PARAMETER Rule     Ereignisse hinter einer Regel der Loganalyse (z. B. L06), Zeitraum über -Hours.
               L23 zeigt nur fremde PowerShell-Skripte, L88 die von Windows selbst, L89 die des Toolkits.
    .EXAMPLE   Search-DUEventLog -ComputerName PC02 -Level Kritisch, Fehler -Text 'Outlook'
    .EXAMPLE   Search-DUEventLog -ComputerName SRV01 -Rule L06 -Hours 168
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [string[]]$LogName = @('System', 'Application'), [int[]]$Id, [string[]]$ProviderName,
        [ValidateSet('Kritisch', 'Fehler', 'Warnung', 'Information')][string[]]$Level, [string]$Text, [ValidateRange(1, 720)][int]$Hours = 24,
        [ValidateRange(1, 2000)][int]$MaxEvents = 200, [pscredential]$Credential, [ValidatePattern('^L\d\d$')][string]$Rule)
    if (-not $ComputerName) { $ComputerName = @($env:COMPUTERNAME) }
    if ($Rule) {
        if ($Rule -eq 'L87') { $Rule = 'L18' }
        if ($Rule -in 'L23', 'L88', 'L89') {
            # Markierte PowerShell-Skripte: L23 = fremde, L88 = von Windows erzeugte, L89 = eigene. Je Skript eine Zeile, die neueste Ausführung zuerst
            return @(foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:DUPsScriptBlock -ArgumentList @((Get-Date).AddHours(-$Hours), 20000, [string]$Text, 600, (Get-DUWinScriptKnown $ComputerName)) -Credential $Credential)) {
                    $n = ($r.ComputerName -split '\.')[0].ToUpper(); $row = { param($at, $lv, $m) [pscustomobject]@{ Computer = $n; Zeit = $at; Protokoll = 'Microsoft-Windows-PowerShell/Operational'; Quelle = 'Microsoft-Windows-PowerShell'; Id = 4104; Ebene = $lv; Meldung = $m } }
                    if (-not $r.Ok) { if ([string]$r.Error -notmatch 'No events were found|keine Ereignisse') { & $row $null 'Fehler' "nicht gelesen: $($r.Error)" }; continue }
                    $sp = Split-DUPsScript ([string]$r.Data.Json) $n; $what = switch ($Rule) { 'L89' { 'Skript dieses Toolkits' } 'L88' { 'Skript von Windows' } default { 'Fremdes Skript' } }
                    foreach ($x in @($(switch ($Rule) { 'L89' { $sp.Own } 'L88' { $sp.Win } default { $sp.Other } }) | Select-Object -First $MaxEvents)) { & $row ([datetime]$x.Last) 'Warnung' "$what, $([int]$x.N)-mal seit $(([datetime]$x.First).ToString('dd.MM.yyyy HH:mm'))$(if ([string]$x.Path) { ", Datei $($x.Path)" })$(if (-not [string]$x.H) { ', unvollständig protokolliert' }): $($x.Sample)" }
                })
        }
        # Ereignisse hinter einer Regel der Loganalyse (z. B. L06): je Abfrage der Regel suchen
        $r = @($script:DULogRules | Where-Object { $_.Id -eq $Rule })[0]
        if (-not $r) { throw "Regel $Rule unbekannt (Get-DULogRule)." }
        $rows = @(foreach ($q in @($r.Q)) {
                $a = @{ ComputerName = $ComputerName; LogName = @($q.L); Id = @($q.I); Hours = $Hours; MaxEvents = $MaxEvents }
                if (@($q.P).Count) { $a.ProviderName = @($q.P) }; if ($q.V) { $a.Level = @(foreach ($v in @($q.V)) { @('', 'Kritisch', 'Fehler', 'Warnung')[[int]$v] }) }; if ($Text) { $a.Text = $Text }; if ($Credential) { $a.Credential = $Credential }
                Search-DUEventLog @a })
        return @($rows | Sort-Object Computer, @{ e = { $_.Zeit }; Descending = $true })
    }
    $lv = @(foreach ($l in @($Level)) { switch ($l) { 'Kritisch' { 1 } 'Fehler' { 2 } 'Warnung' { 3 } 'Information' { 4; 0 } } })
    $args2 = @(, [string[]]@($LogName)) + @(, [int[]]@($Id)) + @(, [string[]]@($ProviderName)) + @(, [int[]]$lv) + @([string]$Text, $Hours, $MaxEvents)
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:DULogSearchBlock -ArgumentList $args2 -Credential $Credential)) {
        $n = ($r.ComputerName -split '\.')[0].ToUpper()
        if (-not $r.Ok) { [pscustomobject]@{ Computer = $n; Zeit = $null; Protokoll = ''; Quelle = ''; Id = 0; Ebene = 'Fehler'; Meldung = "nicht gelesen: $($r.Error)" }; continue }
        foreach ($e in @($r.Data | Where-Object { $_ -and $_.PSObject.Properties['Meldung'] })) { [pscustomobject]@{ Computer = $n; Zeit = $e.Zeit; Protokoll = $e.Protokoll; Quelle = $e.Quelle; Id = $e.Id; Ebene = $e.Ebene; Meldung = $e.Meldung } }
    }
}

function Export-DULogAnalysisReport {
    <#
    .SYNOPSIS  Bericht der Loganalyse (HTML/CSV) je Computer mit Ampel, Aufschlüsselung, Beispiel und Empfehlung.
    .EXAMPLE   Export-DULogAnalysisReport -Cached
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [int]$Days, [string]$Path, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $ga = @{ Config = $cfg }; if ($ComputerName) { $ga.ComputerName = $ComputerName }; if ($Cached) { $ga.Cached = $true } else { if ($Days) { $ga.Days = $Days }; if ($Credential) { $ga.Credential = $Credential } }
    $find = @(Get-DULogAnalysis @ga)
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Loganalyse_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $find | Select-Object Computer, Id, Ampel, Bereich, Pruefung, Anzahl, Zeitraum, Details, Beispiel, Empfehlung, Doku | Export-Csv -Path (Join-Path $Path 'Loganalyse.csv') -Delimiter ';' -NoTypeInformation -Encoding UTF8
    $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $col = @{ Rot = '#EF9A9A'; Gelb = '#FFE082'; 'Grün' = '#A5D6A7'; Info = '#E3F2FD' }
    $sum = foreach ($g in @($find | Group-Object Computer)) {
        $r = @($g.Group | Where-Object Ampel -eq 'Rot').Count; $y = @($g.Group | Where-Object Ampel -eq 'Gelb').Count
        $a = 'Grün'; if ($r) { $a = 'Rot' } elseif ($y) { $a = 'Gelb' }
        "<tr><td style='background:$($col[$a]);font-weight:600'>$a</td><td><a href='#$(& $enc $g.Name)'>$(& $enc $g.Name)</a></td><td>$r</td><td>$y</td></tr>" }
    $sec = foreach ($g in @($find | Group-Object Computer)) {
        "<h2 id='$(& $enc $g.Name)'>$(& $enc $g.Name)</h2><table><tr><th>Ampel</th><th>Bereich</th><th>Prüfung</th><th>Anzahl</th><th>Zeitraum</th><th>Details</th><th>Empfehlung</th></tr>" + ((@($g.Group | ForEach-Object {
            $lnk = if ($_.Doku) { "<br><a href='$(& $enc $_.Doku)'>Anleitung</a>" } else { '' }
            "<tr><td style='background:$($col[[string]$_.Ampel]);font-weight:600'>$($_.Ampel)</td><td>$(& $enc $_.Bereich)</td><td>$(& $enc $_.Pruefung)<br><span class='m'>$($_.Id)</span></td><td>$(& $enc $_.Anzahl)</td><td>$(& $enc $_.Zeitraum)</td><td>$(& $enc $_.Details)$(if ($_.Beispiel) { "<br><span class='m'>$(& $enc $_.Beispiel)</span>" })</td><td>$(& $enc $_.Empfehlung)$lnk</td></tr>" })) -join '') + '</table>' }
    $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Loganalyse</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px;width:100%}td,th{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777;font-size:11px}
@media print{body{margin:0;font-size:10px}tr{page-break-inside:avoid}td{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>Loganalyse: Ereignisprotokolle der Arbeitsstationen und Server</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit dem WinDomain Toolkit - nur lesend, Regeln L01-L34, häufige Fehler L99, Angriffe von außen E, DHCP und DNS D</p>
<table><tr><th>Ampel</th><th>Computer</th><th>Rot</th><th>Gelb</th></tr>$($sum -join '')</table>$($sec -join '')</body></html>
"@
    $h = Join-Path $Path 'Loganalyse.html'; [IO.File]::WriteAllText($h, $html, (New-Object Text.UTF8Encoding($true)))
    Get-Item $Path
}
