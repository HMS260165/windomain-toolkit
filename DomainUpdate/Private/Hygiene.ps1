# =============================================================================
# DomainUpdate - AD-Hygiene und Best Practices (v4.0)
# Prüfung mit Ampel (Rot/Gelb/Grün/Info) + optionale Korrekturen (Vorschau, Rückfrage, Sicherung)
# Lesen ohne RSAT (ADSI + WinRM), Schreiben per ADSI bzw. auf den DCs per WinRM.
# =============================================================================

$script:DUAdLevels = @{ 0 = '2000'; 1 = '2003 interim'; 2 = '2003'; 3 = '2008'; 4 = '2008 R2'; 5 = '2012'; 6 = '2012 R2'; 7 = '2016'; 10 = '2025' }
$script:DUUacFlags = [ordered]@{ 0x20 = 'kein Kennwort erforderlich'; 0x80 = 'umkehrbare Verschlüsselung'; 0x200000 = 'nur DES'; 0x400000 = 'keine Kerberos-Vorauthentifizierung' }

# Korrekturen: Text für Vorschau/Rückfrage; Remote = per WinRM auf den Zielen
$script:DUAdFixes = [ordered]@{
    TimePdc        = @{ Remote = $true;  Text = 'PDC-Emulator holt die Zeit von externen NTP-Servern ({1}); Dienst w32time wird neu gestartet. Vorherige Werte werden gesichert.' }
    TimeDomHier    = @{ Remote = $true;  Text = 'Diese DCs/Server synchronisieren die Zeit wieder über die Domänenhierarchie (NT5DS). Vorherige Werte werden gesichert.' }
    Smb1Off        = @{ Remote = $true;  Text = 'SMBv1 wird auf diesen Systemen abgeschaltet (Set-SmbServerConfiguration). Sehr alte Geräte (z. B. Scanner mit SMB1) können danach nicht mehr auf Freigaben schreiben.' }
    SmbSign        = @{ Remote = $true;  Text = 'SMB-Signierung wird auf diesen Systemen erzwungen. Sehr alte Geräte/NAS ohne Signierung verlieren den Zugriff.' }
    LdapSigning    = @{ Remote = $true;  Text = 'LDAP-Signierung wird auf den DCs erzwungen (LDAPServerIntegrity = 2) und Channel Binding aktiviert (LdapEnforceChannelBinding = 1). Geräte mit einfacher LDAP-Anmeldung ohne Signierung (z. B. alte Scanner/Kopierer für das Adressbuch) funktionieren danach evtl. nicht mehr. Vorher im Ereignisprotokoll (Ereignis 2889) prüfen.' }
    Ntlm           = @{ Remote = $true;  Text = 'LAN Manager-Authentifizierungsebene wird auf den DCs auf 5 gesetzt (nur NTLMv2, LM/NTLMv1 abgelehnt). Sehr alte Geräte/Programme mit NTLMv1 können sich danach nicht mehr anmelden.' }
    DnsScavenging  = @{ Remote = $true;  Text = 'DNS-Aufräumen (Scavenging) wird auf genau einem DC eingeschaltet (7 Tage) und die Alterung für alle Zonen aktiviert. Veraltete dynamische Einträge werden danach automatisch entfernt, statische Einträge bleiben.' }
    SpoolerOff     = @{ Remote = $true;  Text = 'Druckwarteschlange wird auf diesen DCs beendet und deaktiviert (PrintNightmare). Nur DCs ohne freigegebene Drucker.' }
    RecycleBin     = @{ Remote = $false; Text = 'Der AD-Papierkorb wird für die Gesamtstruktur aktiviert. ACHTUNG: Das lässt sich NICHT rückgängig machen (ist aber ausdrücklich empfohlen).' }
    DisableStale   = @{ Remote = $false; Text = 'Diese Konten werden deaktiviert (nicht gelöscht) und in der Beschreibung markiert{1}. Vorher werden sie gesichert; Reaktivieren jederzeit möglich.' }
    ClearFlags     = @{ Remote = $false; Text = 'Bei diesen Konten werden unsichere Kontoeinstellungen entfernt ({1}). Vorher werden sie gesichert.' }
    Guest          = @{ Remote = $false; Text = 'Das Gastkonto wird deaktiviert.' }
    MachineQuota   = @{ Remote = $false; Text = 'ms-DS-MachineAccountQuota wird auf 0 gesetzt: normale Benutzer können keine Computer mehr in die Domäne aufnehmen (nur noch Admins bzw. delegierte Konten).' }
    ProtectedUsers = @{ Remote = $false; Text = 'Diese Admin-Konten werden in die Gruppe „Protected Users“ aufgenommen. Folgen: keine NTLM-Anmeldung, keine Delegierung, keine zwischengespeicherte Anmeldung (offline), Kerberos-Tickets max. 4 Stunden. Nicht für Dienstkonten! Ein Notfall-Admin (z. B. Administrator) bleibt bewusst draußen.' }
    Krbtgt         = @{ Remote = $false; Text = 'Das Kennwort des Kontos krbtgt wird EINMAL auf einen Zufallswert zurückgesetzt. Empfohlen sind zwei Rücksetzungen im Abstand von mind. 10 Stunden (nach der Replikation) – die zweite also frühestens morgen erneut ausführen. Laufende Kerberos-Tickets bleiben bis zur zweiten Rücksetzung gültig.' }
}

# Anleitungen beim Hersteller (Microsoft Learn), je Prüfpunkt - URLs geprüft 12.12.2026
$script:DUAdDocs = @{
    'HOST' = 'https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management'
    'R1' = 'https://technet.microsoft.com/en-us/library/dd378865(v=ws.10)'
    'R6' = 'https://learn.microsoft.com/en-us/windows-server/administration/performance-tuning/role/active-directory-server/capacity-planning-for-active-directory-domain-services'
    'R7' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-fsmo-roles'
    'T1' = 'https://learn.microsoft.com/en-us/services-hub/microsoft-engage-center/health/remediation-steps-ad/configure-the-root-pdc-with-an-authoritative-time-source-and-avoid-widespread-time-skew'
    'T2' = 'https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/How-the-Windows-Time-Service-Works'
    'T3' = 'https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/How-the-Windows-Time-Service-Works'
    'B1' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-backing-up-system-state'
    'B2' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-backing-up-a-full-server'
    'B3' = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/high-availability/shadow-copies-of-shared-folders'
    'B4' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/active-directory-recycle-bin'
    'B5' = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/shelf-life-system-state-backup-ad'
    'K1' = 'https://learn.microsoft.com/en-us/services-hub/health/remediation-steps-ad/regularly-check-for-and-remove-inactive-user-accounts-in-active-directory'
    'K2' = 'https://learn.microsoft.com/en-us/services-hub/health/remediation-steps-ad/regularly-check-for-and-remove-inactive-user-accounts-in-active-directory'
    'K3' = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/useraccountcontrol-manipulate-account-properties'
    'K4' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts'
    'K5' = 'https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/accounts-guest-account-status'
    'K6' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models'
    'P1' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models'
    'P2' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models'
    'P3' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models'
    'P4' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts'
    'P5' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory'
    'P6' = 'https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group'
    'P7' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password'
    'P8' = 'https://learn.microsoft.com/en-us/windows-server/security/kerberos/kerberos-constrained-delegation-overview'
    'P9' = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/default-workstation-numbers-join-domain'
    'P10' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups'
    'P11' = 'https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview'
    'S1' = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3'
    'S2' = 'https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing'
    'S3' = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server'
    'S4' = 'https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level'
    'S5' = 'https://learn.microsoft.com/en-us/defender-for-identity/security-posture-assessments/identity-infrastructure'
    'R2' = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/diagnose-replication-failures'
    'R3' = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/dcdiag'
    'R4' = 'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/dfsrmig'
    'R5' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/identifying-your-functional-level-upgrade'
    'R8' = 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/redirect-users-computers-containers'
    'D1' = 'https://learn.microsoft.com/en-us/windows-server/networking/dns/configure-aging-scavenging'
    'V0' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts'
    'V1' = 'https://learn.microsoft.com/en-us/entra/architecture/service-accounts-group-managed'
    'V2' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts'
    'V4' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts'
    'V3' = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts'
}

function Get-DUAdHealthSettings([hashtable]$Config) {
    $d = @{ StaleDays = 90; KrbtgtDays = 180; BackupDays = 7; NtpServers = @('0.de.pool.ntp.org', '1.de.pool.ntp.org', 'ptbtime1.ptb.de'); DisabledOu = ''; Exclude = @() }
    if ($Config -and $Config.AdHealth) { foreach ($k in @($Config.AdHealth.Keys)) { if ($null -ne $Config.AdHealth[$k] -and "$($Config.AdHealth[$k])" -ne '') { $d[$k] = $Config.AdHealth[$k] } } }
    $d
}
function ConvertFrom-DUReplMetaData {
    # msDS-ReplAttributeMetaData (XML je Attribut) -> Zeitpunkt der letzten Änderung eines Attributs (z. B. dSASignature = letzte AD-Sicherung)
    param([object[]]$Values, [string]$Attribute = 'dSASignature')
    foreach ($v in @($Values)) {
        try { $x = [xml]([string]$v).Trim([char]0)
            $m = $x.DS_REPL_ATTR_META_DATA
            if ($m -and $m.pszAttributeName -eq $Attribute) { $t = [datetime]::Parse($m.ftimeLastOriginatingChange, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
                if ($t.Year -gt 1601) { return $t.ToLocalTime() } else { return $null } } } catch { }
    }
    $null
}
function ConvertTo-DULdapEscape([string]$s) { ($s -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29') }
function ConvertFrom-DURepadminCsv {
    # repadmin /showrepl * /csv -> Zeilen (spaltenweise, unabhängig von der Sprache der Überschrift)
    param([string[]]$Lines)
    $h = 0..10 | ForEach-Object { "c$_" }
    foreach ($r in @($Lines | Select-Object -Skip 1 | Where-Object { $_ -match ',' } | ConvertFrom-Csv -Header $h)) {
        $f = 0; [void][int]::TryParse([string]$r.c7, [ref]$f)
        [pscustomobject]@{ Typ = $r.c0; Ziel = $r.c2; Kontext = $r.c3; Quelle = $r.c5; Fehler = $f; LetzterFehler = $r.c8; LetzterErfolg = $r.c9; Status = $r.c10 }
    }
}

# ------------------------------- Daten sammeln --------------------------------
# Sammelteil für die AD-Prüfung (DCs, Server) und die Geräteprüfung (Clients); liefert $lg und $gap. Läuft auf dem Zielcomputer, der das Modul nicht kennt.
$script:LogonScanBlock = {
    # Dienste, Aufgaben und IIS mit eigenem Benutzerkonto (nur Kontonamen, niemals Kennwörter). Zeile: Art, Name, Konto, SID, mit Tabulator getrennt
    $lg = New-Object System.Collections.Generic.List[string]; $gap = New-Object System.Collections.Generic.List[string]
    $addLogon = { param([string]$Kind, [string]$Name, [string]$Account)
        $a = $Account.Trim(); if (-not $a -or $a -match '^(LocalSystem|\.\\LocalSystem)$') { return }
        $sid = ''
        if ($a -match '^S-1-[\d-]+$') { $sid = $a; try { $a = (New-Object Security.Principal.SecurityIdentifier($a)).Translate([Security.Principal.NTAccount]).Value } catch { } }
        else { $q = if ($a.StartsWith('.\')) { if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) { $a.Substring(2) } else { "$env:COMPUTERNAME\$($a.Substring(2))" } } else { $a }
            try { $sid = (New-Object Security.Principal.NTAccount($q)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { } }
        if ($sid -and $sid -notmatch '^S-1-5-21-') { return }   # SYSTEM, Lokaler Dienst, Netzwerkdienst, virtuelle Konten (NT SERVICE, IIS APPPOOL)
        $lg.Add((@($Kind, $Name, $a, $sid) | ForEach-Object { $_ -replace '[\x00-\x1F]', ' ' }) -join "`t") }
    try { foreach ($x in @(Get-CimInstance Win32_Service -ErrorAction Stop)) { if ($x.StartMode -ne 'Disabled' -and $x.StartName) { & $addLogon 'Dienst' ([string]$x.DisplayName) ([string]$x.StartName) } } } catch { $gap.Add('Dienste') }
    try { foreach ($x in @(Get-ScheduledTask -ErrorAction Stop)) {
            # nur Aufgaben, die ohne angemeldeten Benutzer laufen; das Konto steht im XML vollständig (Domäne oder SID), in Principal.UserId oft nur der Name
            if ([string]$x.State -eq 'Disabled' -or [string]$x.Principal.LogonType -notin 'Password', 'S4U', 'InteractiveOrPassword') { continue }
            $u = [string]$x.Principal.UserId
            try { $xu = [string](([xml](Export-ScheduledTask -TaskName $x.TaskName -TaskPath $x.TaskPath -ErrorAction Stop)).Task.Principals.Principal.UserId); if ($xu) { $u = $xu } } catch { }
            & $addLogon 'Aufgabe' ([string]$x.TaskName) $u } } catch { $gap.Add('Aufgaben') }
    $ahc = "$env:SystemRoot\System32\inetsrv\config\applicationHost.config"
    if (Test-Path -LiteralPath $ahc) { try { $ix = New-Object Xml.XmlDocument; $ix.Load($ahc)
            foreach ($n in @($ix.SelectNodes("/configuration/system.applicationHost/applicationPools/add[processModel/@identityType='SpecificUser']"))) { & $addLogon 'IIS-Anwendungspool' $n.GetAttribute('name') $n.SelectSingleNode('processModel').GetAttribute('userName') }
            foreach ($n in @($ix.SelectNodes("/configuration/system.applicationHost/sites/site/application/virtualDirectory[@userName!='']"))) { & $addLogon 'IIS-Verzeichnis' "$($n.ParentNode.ParentNode.GetAttribute('name'))$($n.GetAttribute('path'))" $n.GetAttribute('userName') } } catch { $gap.Add('IIS') } }
    # Bekannte Anwendungen: Art des Dienstkontos auch dann, wenn es kein Benutzerkonto ist. Zeile: Dienstname, Anzeigename, Kontoart, Konto, SID
    $ap = New-Object System.Collections.Generic.List[string]
    try { foreach ($x in @(Get-CimInstance Win32_Service -ErrorAction Stop)) {
            if ($x.StartMode -eq 'Disabled' -or "$($x.Name) $($x.DisplayName)" -notmatch '(^| )MSSQL|SQLSERVERAGENT|SQLAgent\$|^ADSync |^VeeamBackupSvc |^MySQL|ActiveImage|Actiphy|Server-?Eye|Lexware|DATEV|\bSage\b|Acronis|PostgreSQL|Firebird|PRTG') { continue }
            $n = [string]$x.StartName; $sid = ''
            if ($n -match '^(LocalSystem|\.\\LocalSystem)$') { $sid = 'S-1-5-18' } else { try { $sid = (New-Object Security.Principal.NTAccount(($n -replace '^\.\\', "$env:COMPUTERNAME\"))).Translate([Security.Principal.SecurityIdentifier]).Value } catch { } }
            $k = if ($sid -eq 'S-1-5-18') { 'System' } elseif ($sid -eq 'S-1-5-19') { 'LokalerDienst' } elseif ($sid -eq 'S-1-5-20') { 'Netzwerkdienst' } elseif ($sid -like 'S-1-5-80-*' -or $n -like 'NT SERVICE\*') { 'Virtuell' } else { 'Konto' }
            $ap.Add((@([string]$x.Name, [string]$x.DisplayName, $k, $n, $sid) | ForEach-Object { $_ -replace '[\x00-\x1F]', ' ' }) -join "`t") } } catch { }
}
function Add-DULogonScan([scriptblock]$Block) {
    $mark = '#<DIENSTKONTEN>#'; $t = $Block.ToString()
    if ($t.IndexOf($mark) -lt 0) { throw "Marke $mark fehlt im Sammelblock." }
    [scriptblock]::Create($t.Replace($mark, $script:LogonScanBlock.ToString()))
}
function Get-DULogonClass {
    # Einordnung eines Kontos, unter dem etwas läuft: Admin, AdminGmsa, Gmsa, Unbekannt (gelöscht/nicht auflösbar), Dienst, Person
    param([string]$Sid, [string]$Sam, [bool]$InDomain, [bool]$Found, [bool]$Admin, [bool]$Spn)
    $rx = '(?i)dienst|service|(^|[-_. ])(svc|srv|sql|iis|app|backup|veeam|scan|task|batch|dhcp|dns|ldap)|(svc|sql|backup|scan)([-_. ]|\d|$)'
    $gm = $InDomain -and $Sam.EndsWith('$')
    if ($Sid -match '-500$' -or $Admin) { if ($gm) { 'AdminGmsa' } else { 'Admin' } }
    elseif ($gm) { 'Gmsa' }
    elseif (-not $Sid -or ($InDomain -and -not $Found)) { 'Unbekannt' }
    elseif ($Spn -or $Sam -match $rx) { 'Dienst' } else { 'Person' }
}
function Format-DULogonList([string[]]$Text) {
    # Fundstellen für das Feld Wert: Plus überträgt höchstens 500 Zeichen. Plus vor 0.43 gibt den Wert auf Nachfrage auch an die KI weiter, dort darum nur die Zahl
    if (Test-DUPlusHost -Before '0.43.0') { return "$($Text.Count) gefunden" }
    $t = "$($Text.Count) gefunden: "; $i = 0
    foreach ($y in $Text) { if ($i -and ($t.Length + $y.Length) -gt 420) { break }; $t += $(if ($i) { '; ' } else { '' }) + $y; $i++ }
    if ($i -lt $Text.Count) { "$t; und $($Text.Count - $i) weitere" } else { $t }
}
# Bekannte Anwendungen: empfohlenes Dienstkonto nur, wo der Hersteller es angibt (Quellen geprüft 22.12.2026). Rx = Dienstname, An = gewünschte Kontoarten, sonst Hinweis
$script:DUAppAccounts = @(
    @{ Name = 'SQL Server'; Rx = '^(MSSQLSERVER|MSSQL\$.+|SQLSERVERAGENT|SQLAgent\$.+)$'; An = @('Virtuell', 'Gmsa', 'Dienst'); Rat = 'virtuelles Konto oder gMSA, nur mit dem SQL Server-Konfigurations-Manager ändern'; Doku = 'https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-windows-service-accounts-and-permissions' }
    @{ Name = 'Entra Connect'; Rx = '^ADSync$'; An = @('Virtuell', 'Gmsa', 'Dienst'); Rat = 'virtuelles Konto oder gMSA, nachträglich ändern unterstützt Microsoft nicht (Neuinstallation)'; Doku = 'https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account' }
    @{ Name = 'Veeam Backup & Replication'; Rx = '^VeeamBackupSvc$'; An = @('System'); Rat = 'Lokales System (Empfehlung von Veeam)'; Doku = 'https://helpcenter.veeam.com/docs/vbr/userguide/install_vbr_account.html' }
    @{ Name = 'MySQL'; Rx = '^MySQL'; An = @('Netzwerkdienst', 'Virtuell', 'Gmsa', 'Dienst'); Rat = 'Netzwerkdienst (Vorgabe des Installationsprogramms)'; Doku = 'https://dev.mysql.com/doc/mysql-installer/en/server-windows-service.html' }
    @{ Name = ''; Rx = 'ActiveImage|Actiphy|Server-?Eye|Lexware|DATEV|\bSage\b|Acronis|PostgreSQL|Firebird|PRTG'; An = @(); Rat = 'keine geprüfte Herstellerangabe, vor einer Umstellung beim Hersteller fragen'; Doku = '' }
)
function Get-DULogonAccount {
    # Domänenkonten zu SIDs nachschlagen: SID -> Sam, Spn, Admin (über Gruppen, auch verschachtelt). Nicht im AD gefunden = fehlt im Ergebnis
    param([string[]]$Sid)
    $res = @{}; $ctx = Get-DUAdContext
    $ds = (New-Object Security.Principal.SecurityIdentifier(([adsi]"LDAP://$($ctx.Dn)").Properties['objectSid'][0], 0)).Value
    $grp = @(foreach ($g in "$ds-512", "$ds-519", "$ds-518", 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551') { try { [string]([adsi]"LDAP://<SID=$g>").Properties['distinguishedName'][0] } catch { } }) | Where-Object { $_ }
    $or = (@($grp | ForEach-Object { "(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-DULdapEscape $_))" }) -join '')
    foreach ($x in @($Sid | Where-Object { $_ -and $_.StartsWith("$ds-") } | Sort-Object -Unique)) {
        $u = @(Search-DUAd -Base $ctx.Dn -Filter "(objectSid=$x)" -Props 'sAMAccountName', 'servicePrincipalName' -Max 1)[0]; if (-not $u) { continue }
        $res[$x] = [pscustomobject]@{ Sam = [string]$u.sAMAccountName; Spn = [bool]$u.servicePrincipalName; Admin = $(if ($or) { [bool]@(Search-DUAd -Base $ctx.Dn -Filter "(&(objectSid=$x)(|$or))" -Props 'sAMAccountName' -Max 1).Count } else { $false }) }
    }
    [pscustomobject]@{ DomainSid = $ds; Accounts = $res }
}
$script:AdHealthHostBlock = {
    param([bool]$IsDC, [string]$Pdc, [string]$Peer)
    $rv = { param($p, $n) try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null } }
    $o = [ordered]@{ Name = $env:COMPUTERNAME; IsDC = $IsDC; TimeType = ''; NtpServer = ''; TimeSource = ''; OffsetSec = $null; Smb1 = $null; SmbSign = $null
        VssCount = $null; VssNewest = $null; WbLast = $null; BackupSoftware = @(); FreeSysPct = $null; Spooler = ''; SharedPrinters = 0
        LdapIntegrity = $null; ChannelBinding = $null; LmLevel = $null; NtFrs = ''; SysvolState = $null; Scavenging = $null; ScavDays = $null; Zones = @(); DcDiag = @(); Logons = @(); LogonApps = @(); LogonGaps = @() }
    $tp = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $o.TimeType = [string](& $rv $tp 'Type'); $o.NtpServer = [string](& $rv $tp 'NtpServer')
    try { $o.TimeSource = ([string](@(& w32tm /query /source 2>$null)[0])).Trim() } catch { }
    $ref = if ($Pdc -and ($Pdc -split '\.')[0] -ne $env:COMPUTERNAME) { $Pdc } elseif ($Peer) { $Peer } else { '' }
    if ($ref) { try { $s = (@(& w32tm /stripchart /computer:$ref /samples:1 /dataonly 2>$null) -join ' ')
            $m = [regex]::Match($s, '([+-]\d+[.,]\d+)s'); if ($m.Success) { $o.OffsetSec = [math]::Round([double]($m.Groups[1].Value -replace ',', '.'), 2) } } catch { } }
    try { $sc = Get-SmbServerConfiguration -ErrorAction Stop; $o.Smb1 = [bool]$sc.EnableSMB1Protocol; $o.SmbSign = [bool]$sc.RequireSecuritySignature } catch { }
    try { $vs = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop); $o.VssCount = $vs.Count; if ($vs) { $o.VssNewest = (@($vs | Sort-Object InstallDate -Descending)[0]).InstallDate } } catch { }
    try { if (Get-Command Get-WBSummary -ErrorAction SilentlyContinue) { $w = Get-WBSummary -ErrorAction Stop; if ($w.LastSuccessfulBackupTime -and $w.LastSuccessfulBackupTime.Year -gt 2000) { $o.WbLast = $w.LastSuccessfulBackupTime } } } catch { }
    try { $o.BackupSoftware = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Veeam|Acronis|Backup Exec|Arcserve|Altaro|NAKIVO|Cobian|Commvault|Datto|Synology Active Backup|Bacula|Iperius|ActiveImage' } | ForEach-Object { "$($_.DisplayName) ($($_.Status))" }) } catch { }
    try { $dk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'" -ErrorAction Stop; if ($dk.Size) { $o.FreeSysPct = [math]::Round(100 * $dk.FreeSpace / $dk.Size, 1) } } catch { }
    try { $sp = Get-Service Spooler -ErrorAction Stop; $o.Spooler = [string]$sp.Status } catch { }
    try { $o.SharedPrinters = @(Get-Printer -ErrorAction Stop | Where-Object Shared).Count } catch { }
    #<DIENSTKONTEN>#
    $o.Logons = $lg.ToArray(); $o.LogonApps = $ap.ToArray(); $o.LogonGaps = $gap.ToArray()
    if ($IsDC) {
        $o.LdapIntegrity = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity'
        $o.ChannelBinding = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LdapEnforceChannelBinding'
        $o.LmLevel = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
        try { $f = Get-Service NtFrs -ErrorAction Stop; $o.NtFrs = [string]$f.Status } catch { }
        $o.SysvolState = & $rv 'HKLM:\SYSTEM\CurrentControlSet\Services\DFSR\Parameters\SysVols\Migrating Sysvols' 'Local State'
        try { $sv = Get-DnsServerScavenging -ErrorAction Stop; $o.Scavenging = [bool]$sv.ScavengingState; $o.ScavDays = $sv.ScavengingInterval.TotalDays
            $o.Zones = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.IsDsIntegrated -and -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' } | ForEach-Object {
                $ag = $null; try { $ag = [bool](Get-DnsServerZoneAging -Name $_.ZoneName -ErrorAction Stop).AgingEnabled } catch { }
                [pscustomobject]@{ Name = $_.ZoneName; Aging = $ag; Reverse = [bool]$_.IsReverseLookupZone } }) } catch { }
        try { if (Get-Command dcdiag.exe -ErrorAction SilentlyContinue) { $o.DcDiag = @(& dcdiag.exe /q 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -First 40) } } catch { }
    }
    [pscustomobject]$o
}

function Get-DUAdHealthData {
    <#
    .SYNOPSIS  Sammelt die Rohdaten für die AD-Prüfung (ADSI + WinRM auf DCs und Server). Meist über Get-DUAdHealth bzw. Export-DUAdHealthReport genutzt.
    #>
    [CmdletBinding()] param([string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [switch]$NoServers)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUAdHealthSettings $cfg
    $ctx = Get-DUAdContext
    $dse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE'); $schemaNc = [string]$dse.Properties['schemaNamingContext'][0]
    $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($ctx.Dn)")
    $D = [ordered]@{ Created = Get-Date; Domain = [ordered]@{}; Dcs = @(); Hosts = @(); Repl = @(); ReplRaw = $false; Users = @(); Computers = @(); Groups = @{}; Settings = $set }
    $dom = $D.Domain; $dom.Dns = $ctx.Dns; $dom.Dn = $ctx.Dn
    $dom.Sid = (New-Object Security.Principal.SecurityIdentifier($root.Properties['objectSid'][0], 0)).Value
    $dom.MachineQuota = $root.Properties['ms-DS-MachineAccountQuota'][0]
    $dom.DomainLevel = $root.Properties['msDS-Behavior-Version'][0]
    try { $dom.ForestLevel = ([adsi]"LDAP://CN=Partitions,$($ctx.Config)").Properties['msDS-Behavior-Version'][0] } catch { }
    try { $dom.Tombstone = ([adsi]"LDAP://CN=Directory Service,CN=Windows NT,CN=Services,$($ctx.Config)").Properties['tombstoneLifetime'][0] } catch { }
    try { $dom.RecycleBin = @(([adsi]"LDAP://CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$($ctx.Config)").Properties['msDS-EnabledFeatureBL']).Count -gt 0 } catch { $dom.RecycleBin = $null }
    $dom.LapsSchema = [bool](@(Search-DUAd -Base $schemaNc -Filter '(lDAPDisplayName=msLAPS-PasswordExpirationTime)' -Scope OneLevel -Max 1).Count)
    $dom.LegacyLaps = [bool](@(Search-DUAd -Base $schemaNc -Filter '(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)' -Scope OneLevel -Max 1).Count)
    try { $root.RefreshCache([string[]]@('msDS-ReplAttributeMetaData')); $dom.AdBackup = ConvertFrom-DUReplMetaData @($root.Properties['msDS-ReplAttributeMetaData']) 'dSASignature' } catch { $dom.AdBackup = $null }
    try { $dom.ComputersContainer = [string]([adsi]"LDAP://<WKGUID=AA312825768811D1ADED00C04FD8D5CD,$($ctx.Dn)>").Properties['distinguishedName'][0] } catch { }
    # DCs + FSMO
    try { $ad = [DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain(); $fo = $ad.Forest
        $dom.Pdc = $ad.PdcRoleOwner.Name
        $dom.Fsmo = [ordered]@{ 'PDC-Emulator' = $ad.PdcRoleOwner.Name; 'RID-Master' = $ad.RidRoleOwner.Name; 'Infrastruktur-Master' = $ad.InfrastructureRoleOwner.Name; 'Schema-Master' = $fo.SchemaRoleOwner.Name; 'Domänennamen-Master' = $fo.NamingRoleOwner.Name }
        $D.Dcs = @($ad.DomainControllers | ForEach-Object { [pscustomobject]@{ Name = $_.Name; OS = [string]$_.OSVersion; Site = [string]$_.SiteName } })
    } catch {
        $D.Dcs = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))' -Props 'dNSHostName', 'operatingSystem' | ForEach-Object { [pscustomobject]@{ Name = $_.dNSHostName; OS = $_.operatingSystem; Site = '' } })
        $dom.Pdc = @($D.Dcs)[0].Name; $dom.Fsmo = [ordered]@{}
    }
    # Konten
    $D.Users = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=person)(objectClass=user))' -Props 'sAMAccountName', 'distinguishedName', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'adminCount', 'servicePrincipalName', 'objectSid', 'whenCreated' | ForEach-Object {
        [pscustomobject]@{ Sam = $_.sAMAccountName; Dn = $_.distinguishedName; Uac = [int]$_.userAccountControl; LastLogon = ConvertFrom-DUFileTime $_.lastLogonTimestamp; PwdLastSet = ConvertFrom-DUFileTime $_.pwdLastSet
            AdminCount = [int]$_.adminCount; Spn = [bool]$_.servicePrincipalName; Sid = $(try { (New-Object Security.Principal.SecurityIdentifier([byte[]]$_.objectSid, 0)).Value } catch { '' }); Created = $_.whenCreated } })
    $D.Computers = @(Search-DUAd -Base $ctx.Dn -Filter '(objectCategory=computer)' -Props 'name', 'dNSHostName', 'distinguishedName', 'userAccountControl', 'lastLogonTimestamp', 'operatingSystem', 'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime', 'whenCreated' | ForEach-Object {
        [pscustomobject]@{ Name = $_.name; Dns = $_.dNSHostName; Dn = $_.distinguishedName; Uac = [int]$_.userAccountControl; LastLogon = ConvertFrom-DUFileTime $_.lastLogonTimestamp; OS = $_.operatingSystem
            Laps = [bool]($_.'msLAPS-PasswordExpirationTime' -or $_.'ms-Mcs-AdmPwdExpirationTime'); IsDc = [bool]([int]$_.userAccountControl -band 0x2000); Created = $_.whenCreated } })
    # Gruppen (rekursive Mitglieder)
    $gs = [ordered]@{ DomainAdmins = "$($dom.Sid)-512"; EnterpriseAdmins = "$($dom.Sid)-519"; SchemaAdmins = "$($dom.Sid)-518"; Administrators = 'S-1-5-32-544'; AccountOperators = 'S-1-5-32-548'
        ServerOperators = 'S-1-5-32-549'; PrintOperators = 'S-1-5-32-550'; BackupOperators = 'S-1-5-32-551'; ProtectedUsers = "$($dom.Sid)-525"; PreWin2000 = 'S-1-5-32-554' }
    foreach ($k in $gs.Keys) {
        try { $g = [adsi]"LDAP://<SID=$($gs[$k])>"; $gdn = [string]$g.Properties['distinguishedName'][0]; if (-not $gdn) { continue }
            $mem = @(Search-DUAd -Base $ctx.Dn -Filter "(memberOf:1.2.840.113556.1.4.1941:=$(ConvertTo-DULdapEscape $gdn))" -Props 'sAMAccountName', 'distinguishedName', 'objectClass' | ForEach-Object { [pscustomobject]@{ Sam = $_.sAMAccountName; Dn = $_.distinguishedName; Class = @($_.objectClass)[-1] } })
            $direct = @($g.Properties['member'] | ForEach-Object { [string]$_ })
            $D.Groups[$k] = [pscustomobject]@{ Dn = $gdn; Members = $mem; DirectSids = @($direct | ForEach-Object { if ($_ -match '^CN=(S-1-[\d-]+),') { $Matches[1] } }) }
        } catch { }
    }
    # Replikation
    if (@($D.Dcs).Count -gt 1 -and (Get-Command repadmin.exe -ErrorAction SilentlyContinue)) { try { $D.Repl = @(ConvertFrom-DURepadminCsv @(& repadmin.exe /showrepl * /csv 2>$null)); $D.ReplRaw = $true } catch { } }
    # DCs und Server per WinRM
    $peer = (@([string]$set.NtpServers)[0] -split '[ ,]')[0]
    $srv = @(); if (-not $NoServers) { $lim = (Get-Date).AddDays(-30); $srv = @($D.Computers | Where-Object { -not $_.IsDc -and -not ($_.Uac -band 2) -and $_.OS -like '*Server*' -and $_.Dns -and $_.LastLogon -gt $lim } | ForEach-Object Dns) }
    $runs = @(@{ T = @($D.Dcs | ForEach-Object Name); Dc = $true }, @{ T = $srv; Dc = $false })
    foreach ($r in $runs) { if (-not $r.T) { continue }
        foreach ($x in @(Invoke-DUOnTargets -ComputerName $r.T -ScriptBlock (Add-DULogonScan $script:AdHealthHostBlock) -ArgumentList @($r.Dc, [string]$dom.Pdc, $peer) -Credential $Credential)) {
            if ($x.Ok) { $h = $x.Data; $h | Add-Member -NotePropertyName Target -NotePropertyValue $x.ComputerName -Force; $h | Add-Member -NotePropertyName Error -NotePropertyValue '' -Force; $D.Hosts += $h }
            else { Write-DULog "$($x.ComputerName) : AD-Prüfung | FEHLER: $($x.Error)" 'WARN'; $D.Hosts += [pscustomobject]@{ Name = ($x.ComputerName -split '\.')[0].ToUpper(); Target = $x.ComputerName; IsDC = $r.Dc; Error = $x.Error } }
        } }
    [pscustomobject]$D
}

# ------------------------------- Bewertung (testbar) ---------------------------
function Get-DUAdHealthFindings {
    <# Bewertet die Rohdaten. Ergebnis: Id, Bereich, Pruefung, Ampel (Rot/Gelb/Grün/Info), Wert, Empfehlung, Fix, Objekte, Ziele #>
    param([Parameter(Mandatory)]$Data, [datetime]$Now = (Get-Date))
    $set = if ($Data.Settings) { $Data.Settings } else { Get-DUAdHealthSettings $null }
    $out = New-Object System.Collections.Generic.List[object]
    $F = { param($id, $area, $check, $amp, $val, $rec, $fix = '', $obj = @(), $tgt = @())
        $out.Add([pscustomobject]@{ Id = $id; Bereich = $area; Pruefung = $check; Ampel = $amp; Wert = [string]$val; Empfehlung = $rec; Fix = $fix; FixText = $(if ($fix) { 'ja' } else { '' }); Anzahl = @($obj).Count; Objekte = @($obj); Ziele = @($tgt); Doku = [string]$script:DUAdDocs[$(if ($id -like 'HOST-*') { 'HOST' } else { $id })]; Skript = $(if ($script:DUAdScripts -and $script:DUAdScripts.ContainsKey([string]$id) -and $amp -ne 'Grün') { 'ja' } else { '' }) }) }
    $fd = { param($d) if ($d) { ([datetime]$d).ToString('dd.MM.yyyy') } else { 'nie' } }
    $short = { param($n) ([string]$n -split '\.')[0].ToUpper() }
    $dom = $Data.Domain; $hosts = @($Data.Hosts); $ok = @($hosts | Where-Object { -not $_.Error })
    $dcs = @($ok | Where-Object IsDC); $pdcS = & $short $dom.Pdc
    $excl = @($set.Exclude)
    $users = @($Data.Users | Where-Object { $_.Sam -notin $excl }); $comps = @($Data.Computers | Where-Object { $_.Name -notin $excl })
    $isOn = { param($o) -not ([int]$o.Uac -band 2) }
    $rid = { param($o) [int](([string]$o.Sid -split '-')[-1]) }

    # --- Erreichbarkeit
    foreach ($h in @($hosts | Where-Object Error)) { & $F "HOST-$($h.Name)" 'Domänencontroller' "Erreichbarkeit $($h.Name)" $(if ($h.IsDC) { 'Rot' } else { 'Gelb' }) $h.Error 'Per WinRM nicht erreichbar - die Prüfungen für dieses System fehlen. WinRM/Firewall prüfen (Menü Einrichtung).' }

    # --- Zeit
    $pdc = @($dcs | Where-Object { $_.Name -eq $pdcS })[0]
    if ($pdc) {
        $good = $pdc.TimeType -eq 'NTP' -and $pdc.NtpServer -and $pdc.TimeSource -notmatch 'Local CMOS|Free-running|VM IC|Hyper-V|^$'
        & $F 'T1' 'Zeit' 'Zeitquelle PDC-Emulator' $(if ($good) { 'Grün' } else { 'Rot' }) "$($pdc.Name): Typ $($pdc.TimeType), NtpServer '$($pdc.NtpServer)', Quelle '$($pdc.TimeSource)'" 'Der PDC-Emulator ist die Zeitquelle der Domäne und muss die Zeit von zuverlässigen externen NTP-Servern holen (nicht von der Hardware-Uhr oder dem Hyper-V-Host). Kerberos verträgt max. 5 Minuten Abweichung.' $(if (-not $good) { 'TimePdc' }) @($pdc.Name) @($pdc.Target)
    }
    $others = @($ok | Where-Object { $_.Name -ne $pdcS -and $_.TimeType })
    if ($others) { $bad = @($others | Where-Object { $_.TimeType -ne 'NT5DS' })
        & $F 'T2' 'Zeit' 'Zeitquelle übrige DCs/Server' $(if ($bad) { 'Gelb' } else { 'Grün' }) $(if ($bad) { "$($bad.Count) von $($others.Count) nicht über die Domänenhierarchie" } else { "alle $($others.Count) über die Domänenhierarchie (NT5DS)" }) 'Alle Systeme außer dem PDC-Emulator sollen die Zeit aus der Domänenhierarchie beziehen (Typ NT5DS), nicht von eigenen NTP-Servern oder dem Hyper-V-Host.' $(if ($bad) { 'TimeDomHier' }) @($bad | ForEach-Object { "$($_.Name): $($_.TimeType) $($_.NtpServer) ($($_.TimeSource))" }) @($bad | ForEach-Object Target) }
    $offs = @($ok | Where-Object { $null -ne $_.OffsetSec })
    if ($offs) { $mx = ($offs | ForEach-Object { [math]::Abs([double]$_.OffsetSec) } | Measure-Object -Maximum).Maximum; $bad = @($offs | Where-Object { [math]::Abs([double]$_.OffsetSec) -gt 2 })
        & $F 'T3' 'Zeit' 'Zeitabweichung' $(if ($mx -gt 300) { 'Rot' } elseif ($mx -gt 2) { 'Gelb' } else { 'Grün' }) "max. $([math]::Round($mx, 1)) s" 'Abweichung zum PDC-Emulator (bzw. PDC zum NTP-Server). Über 5 Minuten schlagen Kerberos-Anmeldungen fehl. Abhilfe: w32tm /resync, Zeitquelle prüfen.' '' @($bad | ForEach-Object { "$($_.Name): $($_.OffsetSec) s" }) }

    # --- Sicherung
    $bk = $dom.AdBackup; $age = if ($bk) { ($Now - [datetime]$bk).TotalDays } else { $null }
    & $F 'B1' 'Sicherung' 'AD-Sicherung (Systemstatus)' $(if ($null -eq $age -or $age -gt 30) { 'Rot' } elseif ($age -gt $set.BackupDays) { 'Gelb' } else { 'Grün' }) $(if ($bk) { "letzte Sicherung $(& $fd $bk) (vor $([math]::Floor($age)) Tagen)" } else { 'keine AD-Sicherung bekannt' }) "Mindestens ein DC muss regelmäßig (täglich, max. $($set.BackupDays) Tage) mit Systemstatus gesichert werden (Windows Server-Sicherung oder AD-fähige Sicherungssoftware). Eine Sicherung älter als die Tombstone-Lebensdauer ist wertlos."
    $nobk = @($dcs | Where-Object { -not $_.WbLast -and -not @($_.BackupSoftware).Count })
    if ($dcs) { & $F 'B2' 'Sicherung' 'Sicherungssoftware auf den DCs' $(if ($nobk) { 'Gelb' } else { 'Grün' }) $(if ($nobk) { "keine erkannt auf: $(@($nobk.Name) -join ', ')" } else { (@($dcs | ForEach-Object { "$($_.Name): $(if ($_.WbLast) { "WSB $(& $fd $_.WbLast)" } else { @($_.BackupSoftware)[0] })" }) -join '; ') }) 'Erkannt werden Windows Server-Sicherung sowie gängige Sicherungsprogramme (Veeam, Acronis, …). Falls die Sicherung vom Hyper-V-Host bzw. extern erfolgt: AD-fähig (VSS, „Application-aware“) muss sie sein.' '' @($nobk | ForEach-Object Name) }
    $vss = @($ok | Where-Object { $null -ne $_.VssCount })
    if ($vss) { $nov = @($vss | Where-Object { $_.VssCount -eq 0 })
        & $F 'B3' 'Sicherung' 'Schattenkopien (VSS)' $(if ($nov) { 'Gelb' } else { 'Grün' }) $(if ($nov) { "keine Schattenkopien auf $($nov.Count) von $($vss.Count) Systemen" } else { "auf allen $($vss.Count) Systemen vorhanden" }) 'Schattenkopien auf Datei-Servern (Freigaben) ermöglichen Benutzern das Wiederherstellen früherer Versionen. Ersetzen keine Sicherung. Einrichten: Laufwerkseigenschaften > Schattenkopien.' '' @($vss | ForEach-Object { "$($_.Name): $($_.VssCount) Schattenkopien$(if ($_.VssNewest) { ", neueste $(& $fd $_.VssNewest)" })" }) }
    & $F 'B4' 'Sicherung' 'AD-Papierkorb' $(if ($dom.RecycleBin) { 'Grün' } elseif ($null -eq $dom.RecycleBin) { 'Info' } else { 'Gelb' }) $(if ($dom.RecycleBin) { 'aktiviert' } elseif ($null -eq $dom.RecycleBin) { 'unbekannt' } else { 'nicht aktiviert' }) 'Mit dem AD-Papierkorb lassen sich versehentlich gelöschte Benutzer, Gruppen und OUs samt Attributen und Gruppenmitgliedschaften wiederherstellen.' $(if ($dom.RecycleBin -eq $false) { 'RecycleBin' })
    $tsl = if ($dom.Tombstone) { [int]$dom.Tombstone } else { $null }
    & $F 'B5' 'Sicherung' 'Tombstone-Lebensdauer' $(if ($tsl -and $tsl -lt 180) { 'Gelb' } else { 'Grün' }) $(if ($tsl) { "$tsl Tage" } else { 'Standard (180 Tage)' }) 'Gelöschte Objekte bleiben so lange erhalten; Sicherungen und DCs, die länger offline waren, sind danach unbrauchbar. Empfohlen: 180 Tage.'

    # --- Konten
    $lim = $Now.AddDays(-[int]$set.StaleDays)
    $stU = @($users | Where-Object { & $isOn $_ } | Where-Object { (& $rid $_) -ge 1000 -and $(if ($_.LastLogon) { $_.LastLogon -lt $lim } else { $_.Created -and [datetime]$_.Created -lt $lim }) })
    & $F 'K1' 'Konten' "Inaktive Benutzerkonten (> $($set.StaleDays) Tage)" $(if ($stU) { 'Gelb' } else { 'Grün' }) "$($stU.Count) aktivierte Konten ohne Anmeldung" 'Nicht mehr genutzte Konten deaktivieren (nicht sofort löschen) und nach einer Frist entfernen. Dienstkonten vorher prüfen; Ausnahmen: AdHealth.Exclude in der Konfiguration.' $(if ($stU) { 'DisableStale' }) @($stU | ForEach-Object { "$($_.Sam) (letzte Anmeldung $(& $fd $_.LastLogon))" }) @($stU | ForEach-Object Dn)
    $stC = @($comps | Where-Object { -not $_.IsDc -and (& $isOn $_) } | Where-Object { if ($_.LastLogon) { $_.LastLogon -lt $lim } else { $_.Created -and [datetime]$_.Created -lt $lim } })
    & $F 'K2' 'Konten' "Inaktive Computerkonten (> $($set.StaleDays) Tage)" $(if ($stC) { 'Gelb' } else { 'Grün' }) "$($stC.Count) aktivierte Computer ohne Anmeldung" 'Alte Computerkonten deaktivieren und nach einer Frist löschen (vorher prüfen, ob es z. B. ein Cluster-/Dienstobjekt ist).' $(if ($stC) { 'DisableStale' }) @($stC | ForEach-Object { "$($_.Name) ($($_.OS), letzte Anmeldung $(& $fd $_.LastLogon))" }) @($stC | ForEach-Object Dn)
    $mask = 0; foreach ($k in $script:DUUacFlags.Keys) { $mask = $mask -bor $k }
    $fl = @(@($users) + @($comps | Where-Object { -not $_.IsDc }) | Where-Object { (& $isOn $_) -and ([int]$_.Uac -band $mask) })
    & $F 'K3' 'Konten' 'Unsichere Kontoeinstellungen' $(if ($fl) { 'Rot' } else { 'Grün' }) $(if ($fl) { "$($fl.Count) Konten" } else { 'keine' }) 'Kein Kennwort erforderlich (PASSWD_NOTREQD), umkehrbare Verschlüsselung, nur DES oder keine Kerberos-Vorauthentifizierung (AS-REP-Roasting) sind Einfallstore und sollten entfernt werden.' $(if ($fl) { 'ClearFlags' }) @($fl | ForEach-Object { $u = $_; $n = if ($u.Sam) { $u.Sam } else { $u.Name }; "$n`: $((@($script:DUUacFlags.GetEnumerator() | Where-Object { [int]$u.Uac -band $_.Key } | ForEach-Object Value)) -join ', ')" }) @($fl | ForEach-Object Dn)
    $ne = @($users | Where-Object { (& $isOn $_) -and ([int]$_.Uac -band 0x10000) -and (& $rid $_) -ge 1000 })
    & $F 'K4' 'Konten' 'Kennwort läuft nie ab (Kontoeinstellung)' $(if ($ne) { 'Info' } else { 'Grün' }) "$($ne.Count) Konten" 'Bei Dienstkonten besser gMSA verwenden (Menü Sicherheit). Für normale Benutzer regelt die Kennwortrichtlinie den Ablauf (Menü Richtlinien).' '' @($ne | ForEach-Object Sam)
    $gu = @($Data.Users | Where-Object { (& $rid $_) -eq 501 })[0]
    if ($gu) { & $F 'K5' 'Konten' 'Gastkonto' $(if (& $isOn $gu) { 'Rot' } else { 'Grün' }) $(if (& $isOn $gu) { 'aktiviert' } else { 'deaktiviert' }) 'Das Gastkonto muss deaktiviert sein.' $(if (& $isOn $gu) { 'Guest' }) @($gu.Sam) @($gu.Dn) }
    $adm = @($Data.Users | Where-Object { (& $rid $_) -eq 500 })[0]
    if ($adm) { $pa = if ($adm.PwdLastSet) { ($Now - [datetime]$adm.PwdLastSet).TotalDays } else { 9999 }
        & $F 'K6' 'Konten' 'Integriertes Administratorkonto' $(if ($pa -gt 365) { 'Gelb' } else { 'Grün' }) "Name '$($adm.Sam)', Kennwort geändert $(& $fd $adm.PwdLastSet), letzte Anmeldung $(& $fd $adm.LastLogon)" 'Als Notfallkonto mit langem, sicher verwahrtem Kennwort (jährlich ändern) behalten; im Alltag persönliche Admin-Konten verwenden.' '' @($adm.Sam) }

    # --- Privilegierte Konten
    $G = $Data.Groups; $mem = { param($k) @($G[$k].Members | Where-Object { $_ -and $_.Class -ne 'group' }) }
    $da = & $mem 'DomainAdmins'
    if ($G.DomainAdmins) { & $F 'P1' 'Privilegierte Konten' 'Domänen-Admins' $(if ($da.Count -gt 5) { 'Gelb' } else { 'Grün' }) "$($da.Count) Mitglieder" 'So wenige wie möglich (Faustregel max. 2–5). Jeder Admin nutzt ein eigenes Admin-Konto, getrennt vom Alltagskonto (E-Mail/Internet).' '' @($da | ForEach-Object Sam) }
    $ea = @(& $mem 'EnterpriseAdmins') + @(& $mem 'SchemaAdmins') | Where-Object { $_ }
    $eaX = @($ea | Where-Object { $_.Sam -ne $adm.Sam })
    if ($G.EnterpriseAdmins -or $G.SchemaAdmins) { & $F 'P2' 'Privilegierte Konten' 'Organisations-/Schema-Admins' $(if ($eaX) { 'Gelb' } else { 'Grün' }) "$(@($ea).Count) Mitglieder" 'Diese Gruppen sollten im Alltag leer sein (höchstens das integrierte Administratorkonto) und nur für Schema-/Gesamtstruktur-Änderungen befüllt werden.' '' @($ea | ForEach-Object Sam | Sort-Object -Unique) }
    $op = foreach ($k in 'AccountOperators', 'ServerOperators', 'PrintOperators', 'BackupOperators') { foreach ($m in @(& $mem $k)) { "$($m.Sam) ($k)" } }
    & $F 'P3' 'Privilegierte Konten' 'Operatoren-Gruppen' $(if ($op) { 'Gelb' } else { 'Grün' }) "$(@($op).Count) Mitglieder" 'Konten-, Server-, Druck- und Sicherungs-Operatoren haben weitreichende Rechte auf den DCs und sollten leer sein (Rechte lieber gezielt delegieren).' '' @($op)
    $privDn = @(foreach ($k in 'DomainAdmins', 'EnterpriseAdmins', 'SchemaAdmins', 'Administrators', 'AccountOperators', 'ServerOperators', 'PrintOperators', 'BackupOperators') { @(& $mem $k) | ForEach-Object Dn }) | Sort-Object -Unique
    $priv = @($users | Where-Object { $_.Dn -in $privDn })
    $spn = @($priv | Where-Object { $_.Spn -and $_.Sam -ne 'krbtgt' })
    & $F 'P4' 'Privilegierte Konten' 'Admin-Konten mit SPN (Kerberoasting)' $(if ($spn) { 'Rot' } else { 'Grün' }) "$($spn.Count) Konten" 'Privilegierte Konten mit Dienstprinzipalnamen sind per Kerberoasting angreifbar. Dienste mit gMSA betreiben, SPN von Admin-Konten entfernen.' '' @($spn | ForEach-Object Sam)
    $orph = @($users | Where-Object { $_.AdminCount -eq 1 -and $_.Dn -notin $privDn -and $_.Sam -ne 'krbtgt' })
    & $F 'P5' 'Privilegierte Konten' 'Verwaiste adminCount-Markierung' $(if ($orph) { 'Info' } else { 'Grün' }) "$($orph.Count) Konten" 'Ehemalige Admins behalten adminCount=1 und eine eingeschränkte Rechtevererbung. adminCount auf 0 setzen und Vererbung wieder aktivieren (dsa.msc > Sicherheit > Erweitert).' '' @($orph | ForEach-Object Sam)
    if ($G.ProtectedUsers) { $pu = @($G.ProtectedUsers.Members | ForEach-Object Dn)
        $top = @(@(& $mem 'DomainAdmins') + @(& $mem 'EnterpriseAdmins') + @(& $mem 'SchemaAdmins') | Where-Object { $_ } | ForEach-Object Dn | Sort-Object -Unique)
        $miss = @($users | Where-Object { $_.Dn -in $top -and $_.Dn -notin $pu -and (& $rid $_) -ne 500 -and -not $_.Spn -and (& $isOn $_) })
        & $F 'P6' 'Privilegierte Konten' 'Admins in „Protected Users“' $(if ($miss) { 'Gelb' } else { 'Grün' }) "$(@($pu).Count) Mitglieder, $($miss.Count) Admins fehlen" 'Persönliche Admin-Konten in die Gruppe „Protected Users“ aufnehmen (kein NTLM, keine Delegierung, keine zwischengespeicherte Anmeldung). Nicht für Dienstkonten; einen Notfall-Admin draußen lassen.' $(if ($miss) { 'ProtectedUsers' }) @($miss | ForEach-Object Sam) @($miss | ForEach-Object Dn) }
    $kr = @($Data.Users | Where-Object { $_.Sam -eq 'krbtgt' })[0]
    if ($kr) { $ka = if ($kr.PwdLastSet) { ($Now - [datetime]$kr.PwdLastSet).TotalDays } else { 9999 }
        & $F 'P7' 'Privilegierte Konten' 'Kennwortalter krbtgt' $(if ($ka -gt 365) { 'Rot' } elseif ($ka -gt $set.KrbtgtDays) { 'Gelb' } else { 'Grün' }) "zuletzt geändert $(& $fd $kr.PwdLastSet) (vor $([math]::Floor($ka)) Tagen)" "Das krbtgt-Kennwort mind. alle $($set.KrbtgtDays) Tage zweimal (Abstand mind. 10 Stunden) zurücksetzen; nach einem Sicherheitsvorfall sofort." $(if ($ka -gt $set.KrbtgtDays -and $ka -ge 1) { 'Krbtgt' }) @('krbtgt') @($kr.Dn) }
    $ud = @(@($users) + @($comps | Where-Object { -not $_.IsDc }) | Where-Object { (& $isOn $_) -and ([int]$_.Uac -band 0x80000) })
    & $F 'P8' 'Privilegierte Konten' 'Uneingeschränkte Delegierung' $(if ($ud) { 'Rot' } else { 'Grün' }) "$($ud.Count) Konten (außer DCs)" 'Konten mit uneingeschränkter Delegierung können Tickets anderer Benutzer (auch Admins) weiterverwenden. Auf eingeschränkte (ressourcenbasierte) Delegierung umstellen.' '' @($ud | ForEach-Object { if ($_.Sam) { $_.Sam } else { $_.Name } })
    $mq = if ($null -ne $dom.MachineQuota) { [int]$dom.MachineQuota } else { 10 }
    & $F 'P9' 'Privilegierte Konten' 'Computer-Beitrittskontingent (MachineAccountQuota)' $(if ($mq -gt 0) { 'Gelb' } else { 'Grün' }) "$mq" 'Standard 10: jeder Benutzer darf 10 Computer in die Domäne aufnehmen (Angriffsweg, z. B. RBCD). Empfohlen 0 und Aufnahme nur durch Admins bzw. delegiert.' $(if ($mq -gt 0) { 'MachineQuota' })
    if ($G.PreWin2000) { $pw = @($G.PreWin2000.DirectSids | Where-Object { $_ -in 'S-1-5-11', 'S-1-1-0', 'S-1-5-7' })
        $nm = @{ 'S-1-5-11' = 'Authentifizierte Benutzer'; 'S-1-1-0' = 'Jeder'; 'S-1-5-7' = 'Anonym' }
        & $F 'P10' 'Privilegierte Konten' 'Prä-Windows 2000 kompatibler Zugriff' $(if ($pw | Where-Object { $_ -ne 'S-1-5-11' }) { 'Rot' } elseif ($pw) { 'Gelb' } else { 'Grün' }) $(if ($pw) { (@($pw | ForEach-Object { $nm[$_] })) -join ', ' } else { 'keine allgemeinen Gruppen' }) 'Die Gruppe sollte keine „Authentifizierten Benutzer“, „Jeder“ oder „Anonym“ enthalten (erlaubt sonst das Auslesen vieler AD-Attribute). Vorher prüfen, ob alte Anwendungen das brauchen.' '' @($pw | ForEach-Object { $nm[$_] }) }
    $lc = @($comps | Where-Object { -not $_.IsDc -and (& $isOn $_) }); $lw = @($lc | Where-Object { -not $_.Laps })
    & $F 'P11' 'Privilegierte Konten' 'LAPS (lokale Administratorkennwörter)' $(if (-not $dom.LapsSchema -and -not $dom.LegacyLaps) { 'Gelb' } elseif ($lw) { 'Gelb' } else { 'Grün' }) $(if (-not $dom.LapsSchema -and -not $dom.LegacyLaps) { 'nicht eingerichtet (Schema fehlt)' } else { "$($lc.Count - $lw.Count) von $($lc.Count) Computern verwaltet" }) 'Windows LAPS (in Windows 11 und Server 2025 enthalten) vergibt jedem Rechner ein eigenes, regelmäßig wechselndes lokales Admin-Kennwort im AD. Einrichtung: einmal Update-LapsADSchema, Rechte mit Set-LapsADComputerSelfPermission, dann GPO „LAPS“ (Computer > Administrative Vorlagen > System > LAPS).' '' @($lw | ForEach-Object Name)

    # --- Dienstkonten: unter welchen Benutzerkonten laufen Dienste, Aufgaben und IIS auf DCs und Servern
    $lh = @($ok | Where-Object { $_.PSObject.Properties['Logons'] })
    if ($lh) {
        $bySid = @{}; foreach ($u in @($Data.Users)) { if ($u.Sid) { $bySid[[string]$u.Sid] = $u } }
        $admSam = @(foreach ($k in 'DomainAdmins', 'EnterpriseAdmins', 'SchemaAdmins', 'Administrators', 'AccountOperators', 'ServerOperators', 'PrintOperators', 'BackupOperators') { @(& $mem $k) | ForEach-Object Sam }) | Sort-Object -Unique
        $rows = @(foreach ($h in $lh) { foreach ($l in @($h.Logons)) { if (-not $l) { continue }
                    $p = ([string]$l).Split("`t"); if ($p.Count -lt 4) { continue }
                    $sid = $p[3]; $inDom = [bool]($sid -and $dom.Sid -and $sid.StartsWith("$($dom.Sid)-"))
                    $u = $bySid[$sid]; $sam = if ($u) { [string]$u.Sam } else { ($p[2] -split '\\')[-1] }
                    if ($sam -in $excl) { continue }
                    $kl = Get-DULogonClass -Sid $sid -Sam $sam -InDomain $inDom -Found ([bool]$u) -Admin ($inDom -and $sam -in $admSam) -Spn ([bool]($u -and $u.Spn))
                    [pscustomobject]@{ Klasse = $kl; Text = "$($h.Name): $($p[0]) '$($p[1])' ($(if ($kl -eq 'Unbekannt') { "$($p[2]), nicht auflösbar" } elseif ($inDom) { $sam } else { $p[2] }))" } } })
        $sum = { param($x) Format-DULogonList @($x | ForEach-Object Text) }
        $va = @($rows | Where-Object Klasse -eq 'Admin') + @($rows | Where-Object Klasse -eq 'AdminGmsa')
        & $F 'V1' 'Dienstkonten' 'Dienste und Aufgaben mit Administratorkonto' $(if ($va | Where-Object Klasse -eq 'Admin') { 'Rot' } elseif ($va) { 'Gelb' } else { 'Grün' }) $(if ($va) { & $sum $va } else { "keine auf $($lh.Count) Systemen" }) 'Wer den Server übernimmt, kann das gespeicherte Kennwort auslesen und hat dann die Rechte dieses Kontos, oft in der ganzen Domäne. Nach einer Kennwortänderung fällt der Dienst aus und sperrt das Konto. Abhilfe: eigenes Konto je Aufgabe, möglichst gMSA, nur mit den nötigen Rechten. Ein gMSA mit Administratorrechten hat kein auslesbares Dauerkennwort, seine Rechte trotzdem prüfen. Einzeln umstellen und testen.' '' @($va | ForEach-Object Text)
        $vp = @($rows | Where-Object { $_.Klasse -in 'Person', 'Unbekannt' })
        & $F 'V2' 'Dienstkonten' 'Dienste und Aufgaben mit Personenkonto' $(if ($vp) { 'Gelb' } else { 'Grün' }) $(if ($vp) { & $sum $vp } else { "keine auf $($lh.Count) Systemen" }) 'Am Namen ist kein Dienstkonto erkennbar, bitte prüfen. Läuft etwas unter dem Konto eines Mitarbeiters, fällt es aus, wenn sich das Kennwort ändert oder das Konto deaktiviert wird. Abhilfe: eigenes Dienstkonto, möglichst gMSA. Nicht auflösbar bedeutet: Konto gelöscht oder aus einer nicht erreichbaren Domäne.' '' @($vp | ForEach-Object Text)
        $vs = @($rows | Where-Object Klasse -eq 'Dienst')
        & $F 'V3' 'Dienstkonten' 'Dienstkonten mit festem Kennwort' $(if ($vs) { 'Info' } else { 'Grün' }) $(if ($vs) { & $sum $vs } else { "keine auf $($lh.Count) Systemen" }) 'In Ordnung, solange das Konto keine unnötigen Rechte und ein langes, zufälliges Kennwort hat. Unterstützt der Hersteller ein gMSA, übernimmt das AD die Kennwortwechsel. SQL-Server-Konten nur mit dem SQL Server-Konfigurations-Manager ändern.' '' @($vs | ForEach-Object Text)
        $kn = @{ System = 'Lokales System'; LokalerDienst = 'Lokaler Dienst'; Netzwerkdienst = 'Netzwerkdienst' }
        $apps = @(foreach ($h in $lh) { foreach ($l in @($h.LogonApps)) { if (-not $l) { continue }
                    $p = ([string]$l).Split("`t"); if ($p.Count -lt 5) { continue }
                    $d = @($script:DUAppAccounts | Where-Object { $p[0] -match $_.Rx -or (-not $_.Name -and $p[1] -match $_.Rx) })[0]; if (-not $d) { continue }
                    $inDom = [bool]($p[4] -and $dom.Sid -and $p[4].StartsWith("$($dom.Sid)-")); $u = $bySid[$p[4]]; $sam = if ($u) { [string]$u.Sam } else { ($p[3] -split '\\')[-1] }
                    $art = if ($p[2] -ne 'Konto') { $p[2] } else { Get-DULogonClass -Sid $p[4] -Sam $sam -InDomain $inDom -Found ([bool]$u) -Admin ($inDom -and $sam -in $admSam) -Spn ([bool]($u -and $u.Spn)) }
                    $gut = -not $d.An -or $art -in $d.An
                    [pscustomobject]@{ Gut = $gut; Text = "$($h.Name): $(if ($d.Name) { "$($d.Name) " })'$($p[1])' läuft unter $(if ($kn[$art]) { $kn[$art] } elseif ($art -eq 'Virtuell') { 'virtuellem Konto' } else { $sam })$(if (-not $gut -or -not $d.An) { "$(if ($d.An) { ', empfohlen: ' } else { ': ' })$($d.Rat)" })" } } }) | Sort-Object Gut
        if ($apps) { $ab = @($apps | Where-Object { -not $_.Gut })
            & $F 'V4' 'Dienstkonten' 'Bekannte Anwendungen und ihr Dienstkonto' $(if ($ab) { 'Gelb' } else { 'Info' }) (Format-DULogonList @($apps | ForEach-Object Text)) "$(if ($ab) { "$($ab.Count) Dienst(e) weichen von der Empfehlung des Herstellers ab. " })Erkannt werden SQL Server, Entra Connect, Veeam, MySQL und einige Sicherungs-, Überwachungs- und Branchenprogramme. Wo keine geprüfte Herstellerangabe vorliegt, steht das dabei." '' @($apps | ForEach-Object Text) }
        $vg = @($lh | Where-Object { @($_.LogonGaps | Where-Object { $_ }).Count })
        if ($vg) { & $F 'V0' 'Dienstkonten' 'Dienstkonten: Prüfung unvollständig' 'Gelb' ((@($vg | ForEach-Object { "$($_.Name): $(@($_.LogonGaps) -join ', ')" })) -join '; ') 'Diese Bereiche ließen sich nicht lesen. Ein grünes Ergebnis bei den Dienstkonten gilt für diese Systeme nicht.' '' @($vg | ForEach-Object Name) }
    }

    # --- Protokolle
    $s1 = @($ok | Where-Object { $_.Smb1 -eq $true })
    if (@($ok | Where-Object { $null -ne $_.Smb1 })) { & $F 'S1' 'Protokolle' 'SMBv1' $(if ($s1) { 'Rot' } else { 'Grün' }) $(if ($s1) { "aktiv auf $($s1.Count) Systemen" } else { 'überall aus' }) 'SMBv1 ist veraltet und unsicher (WannaCry) und muss aus sein.' $(if ($s1) { 'Smb1Off' }) @($s1 | ForEach-Object Name) @($s1 | ForEach-Object Target) }
    $sg = @($ok | Where-Object { $_.SmbSign -eq $false })
    if (@($ok | Where-Object { $null -ne $_.SmbSign })) { & $F 'S2' 'Protokolle' 'SMB-Signierung erzwungen' $(if ($sg | Where-Object IsDC) { 'Rot' } elseif ($sg) { 'Gelb' } else { 'Grün' }) $(if ($sg) { "nicht erzwungen auf $($sg.Count) Systemen" } else { 'überall erzwungen' }) 'SMB-Signierung verhindert Relay-/Man-in-the-Middle-Angriffe. Auf DCs Pflicht, auf Servern empfohlen (Windows 11 24H2/Server 2025 erzwingen sie standardmäßig).' $(if ($sg) { 'SmbSign' }) @($sg | ForEach-Object Name) @($sg | ForEach-Object Target) }
    if ($dcs) {
        $ls = @($dcs | Where-Object { [int]$_.LdapIntegrity -ne 2 -or [int]$_.ChannelBinding -lt 1 })
        & $F 'S3' 'Protokolle' 'LDAP-Signierung und Channel Binding' $(if ($ls) { 'Gelb' } else { 'Grün' }) $(if ($ls) { (@($ls | ForEach-Object { "$($_.Name): Signierung $(if ($null -eq $_.LdapIntegrity) { 'Standard' } else { $_.LdapIntegrity }), Channel Binding $(if ($null -eq $_.ChannelBinding) { 'Standard' } else { $_.ChannelBinding })" })) -join '; ' } else { 'erzwungen' }) 'DCs sollen LDAP-Signierung verlangen (2) und Channel Binding nutzen (mind. 1). Vorher Ereignis 2889 im Protokoll „Directory Service“ prüfen (unsignierte Anmeldungen, z. B. Scanner).' $(if ($ls) { 'LdapSigning' }) @($ls | ForEach-Object Name) @($ls | ForEach-Object Target)
        $nt = @($dcs | Where-Object { $(if ($null -eq $_.LmLevel) { 3 } else { [int]$_.LmLevel }) -lt 5 })
        & $F 'S4' 'Protokolle' 'NTLM: LAN Manager-Authentifizierungsebene' $(if ($nt) { 'Gelb' } else { 'Grün' }) $(if ($nt) { (@($nt | ForEach-Object { "$($_.Name): $(if ($null -eq $_.LmLevel) { '3 (Standard)' } else { $_.LmLevel })" })) -join '; ' } else { '5 (nur NTLMv2)' }) 'Empfohlen 5: nur NTLMv2, LM und NTLMv1 werden abgelehnt. Am besten per GPO für alle Systeme (Sicherheitsoptionen > Netzwerksicherheit: LAN Manager-Authentifizierungsebene).' $(if ($nt) { 'Ntlm' }) @($nt | ForEach-Object Name) @($nt | ForEach-Object Target)
        $spl = @($dcs | Where-Object { $_.Spooler -eq 'Running' })
        $splFix = @($spl | Where-Object { [int]$_.SharedPrinters -eq 0 })
        & $F 'S5' 'Protokolle' 'Druckwarteschlange auf DCs' $(if ($spl) { 'Rot' } else { 'Grün' }) $(if ($spl) { "läuft auf $(@($spl.Name) -join ', ')" } else { 'aus' }) 'Auf DCs die Druckwarteschlange deaktivieren (PrintNightmare); Drucker auf einem Mitgliedsserver bereitstellen. DCs mit freigegebenen Druckern werden nicht automatisch geändert.' $(if ($splFix) { 'SpoolerOff' }) @($spl | ForEach-Object { "$($_.Name)$(if ($_.SharedPrinters) { " ($($_.SharedPrinters) freigegebene Drucker)" })" }) @($splFix | ForEach-Object Target)
    }

    # --- Domänencontroller / Replikation
    $nDc = @($Data.Dcs).Count
    & $F 'R1' 'Domänencontroller' 'Anzahl Domänencontroller' $(if ($nDc -lt 2) { 'Gelb' } else { 'Grün' }) "$nDc" 'Mindestens zwei DCs (möglichst auf unterschiedlicher Hardware) sichern Anmeldung und DNS bei Ausfall eines DCs. Bei nur einem DC ist die Systemstatus-Sicherung umso wichtiger.' '' @($Data.Dcs | ForEach-Object { "$($_.Name) ($($_.OS))" })
    if ($nDc -gt 1 -and $Data.ReplRaw) { $rf = @($Data.Repl | Where-Object { $_.Fehler -gt 0 -or $_.Typ -match 'ERROR' })
        & $F 'R2' 'Domänencontroller' 'AD-Replikation' $(if ($rf) { 'Rot' } else { 'Grün' }) $(if ($rf) { "$($rf.Count) fehlerhafte Verbindungen" } else { "$(@($Data.Repl).Count) Verbindungen ohne Fehler" }) 'Replikationsfehler führen zu unterschiedlichen Daten auf den DCs. Details: repadmin /showrepl, repadmin /replsummary, dcdiag.' '' @($rf | ForEach-Object { "$($_.Quelle) -> $($_.Ziel) [$($_.Kontext)]: $($_.Fehler) Fehler, letzter Erfolg $($_.LetzterErfolg), $($_.Status)" }) }
    $dd = @($dcs | Where-Object { @($_.DcDiag).Count })
    if ($dcs) { & $F 'R3' 'Domänencontroller' 'dcdiag (nur Fehler)' $(if ($dd) { 'Gelb' } else { 'Grün' }) $(if ($dd) { "Meldungen auf $(@($dd.Name) -join ', ')" } else { 'keine Fehler gemeldet' }) 'dcdiag /q zeigt nur fehlgeschlagene Tests. Einzelne Meldungen (z. B. alte Ereignisse im Systemprotokoll) sind oft harmlos, sollten aber geprüft werden.' '' @($dd | ForEach-Object { $n = $_.Name; @($_.DcDiag) | Select-Object -First 15 | ForEach-Object { "$n`: $_" } }) }
    $fr = @($dcs | Where-Object { $_.NtFrs -eq 'Running' -or ($null -ne $_.SysvolState -and [int]$_.SysvolState -ne 3) })
    if ($dcs) { & $F 'R4' 'Domänencontroller' 'SYSVOL-Replikation (DFSR)' $(if ($fr) { 'Rot' } else { 'Grün' }) $(if ($fr) { 'FRS noch in Verwendung' } else { 'DFSR' }) 'SYSVOL muss per DFSR repliziert werden; FRS wird ab Windows Server 2019 nicht mehr unterstützt (Migration mit dfsrmig).' '' @($fr | ForEach-Object Name) }
    $dl = [int]$dom.DomainLevel; $fl2 = if ($null -ne $dom.ForestLevel) { [int]$dom.ForestLevel } else { $dl }
    & $F 'R5' 'Domänencontroller' 'Funktionsebenen' $(if ([math]::Min($dl, $fl2) -lt 7) { 'Gelb' } else { 'Grün' }) "Domäne $($script:DUAdLevels[$dl]), Gesamtstruktur $($script:DUAdLevels[$fl2])" 'Mindestens Windows Server 2016 (Voraussetzung u. a. für aktuelle Sicherheitsfunktionen). Anheben erst, wenn alle DCs die Version haben - lässt sich nicht rückgängig machen, daher keine automatische Korrektur.'
    $dsk = @($dcs | Where-Object { $null -ne $_.FreeSysPct }); $lowD = @($dsk | Where-Object { $_.FreeSysPct -lt 15 })
    if ($dsk) { & $F 'R6' 'Domänencontroller' 'Freier Speicher Systemlaufwerk' $(if ($dsk | Where-Object { $_.FreeSysPct -lt 5 }) { 'Rot' } elseif ($lowD) { 'Gelb' } else { 'Grün' }) (@($dsk | ForEach-Object { "$($_.Name): $($_.FreeSysPct) %" }) -join '; ') 'Bei vollem Laufwerk stoppt die AD-Datenbank. Mindestens 15 % frei halten.' '' @($lowD | ForEach-Object Name) }
    if ($dom.Fsmo -and @($dom.Fsmo.Keys).Count) { & $F 'R7' 'Domänencontroller' 'FSMO-Rollen' 'Info' (@($dom.Fsmo.Values | ForEach-Object { & $short $_ } | Sort-Object -Unique) -join ', ') 'Zur Dokumentation: welcher DC welche Betriebsmasterrolle hat.' '' @($dom.Fsmo.Keys | ForEach-Object { "$_`: $($dom.Fsmo[$_])" }) }
    if ($dom.ComputersContainer) { $def = $dom.ComputersContainer -match '^CN=Computers,'
        & $F 'R8' 'Domänencontroller' 'Standardort neuer Computer' $(if ($def) { 'Info' } else { 'Grün' }) (Format-DUDn $dom.ComputersContainer) 'Neue Computer landen sonst im Container „Computers“, auf den keine Gruppenrichtlinien verknüpft werden können. Umleiten mit: redircmp "OU=…,DC=…"' }

    # --- DNS
    if ($dcs | Where-Object { $null -ne $_.Scavenging }) {
        $on = @($dcs | Where-Object Scavenging); $zn = @($dcs | ForEach-Object { @($_.Zones) } | Where-Object { $_ -and $_.Aging -eq $false } | ForEach-Object Name | Sort-Object -Unique)
        & $F 'D1' 'DNS' 'DNS-Alterung und Aufräumen' $(if (-not $on -or $zn) { 'Gelb' } else { 'Grün' }) "Aufräumen auf $(if ($on) { @($on.Name) -join ', ' } else { 'keinem DC' }), Zonen ohne Alterung: $($zn.Count)" 'Ohne Aufräumen sammeln sich veraltete dynamische DNS-Einträge (falsche IP-Zuordnung). Alterung für die AD-Zonen aktivieren und Aufräumen auf genau einem DC (7 Tage).' $(if (-not $on -or $zn) { 'DnsScavenging' }) @($zn) @(@($dcs | Where-Object { $_.Name -eq $pdcS }) + @($dcs) | Select-Object -First 1 | ForEach-Object Target)
    }
    $out.ToArray()
}

function Get-DUAdHealthCachePath([hashtable]$Config) { $WhatIfPreference = $false; $d = Join-Path (Get-DUVulnCacheDir $Config) 'AdHealth'; New-Item -ItemType Directory -Path $d -Force -WhatIf:$false | Out-Null; Join-Path $d 'letzte-pruefung.json' }

function Get-DUAdHealth {
    <#
    .SYNOPSIS  AD-Hygiene/Best-Practice-Prüfung mit Ampel: Zeit, Sicherung, Konten, privilegierte Konten, Protokolle, DCs/Replikation, DNS.
    .PARAMETER Cached    Ergebnis der letzten Prüfung (ohne neue Abfrage).
    .EXAMPLE   Get-DUAdHealth | Format-Table Ampel, Bereich, Pruefung, Wert -AutoSize
    #>
    [CmdletBinding()] param([switch]$Cached, [switch]$NoServers, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential, [object]$Data)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $cp = Get-DUAdHealthCachePath $cfg
    if ($Cached) { if (-not (Test-Path $cp)) { throw 'Noch keine AD-Prüfung vorhanden: Get-DUAdHealth ohne -Cached ausführen.' }
        $j = Get-Content $cp -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($f in @($j.Findings)) { $f | Add-Member -NotePropertyName Geprueft -NotePropertyValue ([datetime]$j.Created) -Force; $f }; return }
    $D = if ($Data) { $Data } else { Get-DUAdHealthData -Config $cfg -Credential $Credential -NoServers:$NoServers }
    $find = @(Get-DUAdHealthFindings -Data $D)
    $order = @{ Rot = 0; Gelb = 1; Info = 2; 'Grün' = 3 }
    $find = @($find | Sort-Object { $order[$_.Ampel] }, Bereich, Id)
    try { [pscustomobject]@{ Created = (Get-Date).ToString('o'); Findings = $find } | ConvertTo-Json -Depth 5 | Set-Content -Path $cp -Encoding UTF8 } catch { Write-DULog "AD-Prüfung speichern: $($_.Exception.Message)" 'WARN' }
    Write-DULog ("AD-Prüfung: {0} Rot, {1} Gelb, {2} Grün" -f @($find | Where-Object Ampel -eq 'Rot').Count, @($find | Where-Object Ampel -eq 'Gelb').Count, @($find | Where-Object Ampel -eq 'Grün').Count)
    $find
}

function Get-DUAdHealthFixPlan {
    # Vorschau-Text einer Korrektur (testbar)
    param([Parameter(Mandatory)]$Finding, [hashtable]$Settings)
    if (-not $Settings) { $Settings = Get-DUAdHealthSettings $null }
    $fx = $script:DUAdFixes[[string]$Finding.Fix]; if (-not $fx) { return $null }
    $a1 = switch ($Finding.Fix) { 'TimePdc' { (@($Settings.NtpServers) -join ', ') } 'DisableStale' { if ($Settings.DisabledOu) { " und nach $($Settings.DisabledOu) verschoben" } else { '' } } 'ClearFlags' { (@($script:DUUacFlags.Values) -join ', ') } default { '' } }
    $lines = @("Korrektur: $($Finding.Pruefung)", ($fx.Text -replace '\{1\}', $a1))
    $obj = @($Finding.Objekte); if ($obj) { $lines += "Betroffen ($($obj.Count)): $((@($obj | Select-Object -First 20)) -join '; ')$(if ($obj.Count -gt 20) { ' …' })" }
    $lines
}

$script:AdHealthFixBlock = {
    param([string]$Fix, [hashtable]$P)
    $res = [ordered]@{ Server = $env:COMPUTERNAME; Fix = $Fix; Before = [ordered]@{}; Steps = @() }
    $rv = { param($p, $n) try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null } }
    $setDw = { param($p, $n, $v) $res.Before["$p\$n"] = & $rv $p $n; New-ItemProperty -Path $p -Name $n -Value $v -PropertyType DWord -Force | Out-Null; $res.Steps += "$n = $v" }
    $tp = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    switch ($Fix) {
        'TimePdc' { $res.Before.Type = & $rv $tp 'Type'; $res.Before.NtpServer = & $rv $tp 'NtpServer'
            $peers = (@($P.Peers | ForEach-Object { if ($_ -match ',0x') { $_ } else { "$_,0x8" } })) -join ' '
            & w32tm /config "/manualpeerlist:$peers" /syncfromflags:manual /reliable:yes /update | Out-Null
            Restart-Service w32time -Force; Start-Sleep -Seconds 2; & w32tm /resync /rediscover /nowait | Out-Null; $res.Steps += "NTP-Server: $peers" }
        'TimeDomHier' { $res.Before.Type = & $rv $tp 'Type'; $res.Before.NtpServer = & $rv $tp 'NtpServer'
            & w32tm /config /syncfromflags:domhier /reliable:no /update | Out-Null; Restart-Service w32time -Force; Start-Sleep -Seconds 2; & w32tm /resync /rediscover /nowait | Out-Null; $res.Steps += 'Zeit über Domänenhierarchie (NT5DS)' }
        'Smb1Off' { $res.Before.EnableSMB1Protocol = (Get-SmbServerConfiguration).EnableSMB1Protocol; Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false; $res.Steps += 'SMBv1 aus' }
        'SmbSign' { $c = Get-SmbServerConfiguration; $res.Before.RequireSecuritySignature = $c.RequireSecuritySignature; $res.Before.EnableSecuritySignature = $c.EnableSecuritySignature
            Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force -Confirm:$false; $res.Steps += 'SMB-Signierung erzwungen' }
        'LdapSigning' { $np = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'; & $setDw $np 'LDAPServerIntegrity' 2; if ([int](& $rv $np 'LdapEnforceChannelBinding') -lt 1) { & $setDw $np 'LdapEnforceChannelBinding' 1 } }
        'Ntlm' { & $setDw 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel' 5 }
        'DnsScavenging' { $s = Get-DnsServerScavenging; $res.Before.ScavengingState = $s.ScavengingState; $res.Before.ScavengingInterval = [string]$s.ScavengingInterval
            $res.Before.Zones = @(Get-DnsServerZone | Where-Object { $_.IsDsIntegrated -and -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' } | ForEach-Object { try { "$($_.ZoneName)=$((Get-DnsServerZoneAging -Name $_.ZoneName).AgingEnabled)" } catch { } })
            Set-DnsServerScavenging -ScavengingState $true -ScavengingInterval ([timespan]::FromDays(7)) -RefreshInterval ([timespan]::FromDays(7)) -NoRefreshInterval ([timespan]::FromDays(7)) -ApplyOnAllZones
            foreach ($z in @(Get-DnsServerZone | Where-Object { $_.IsDsIntegrated -and -not $_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' })) { try { Set-DnsServerZoneAging -Name $z.ZoneName -Aging $true; $res.Steps += "Alterung $($z.ZoneName)" } catch { $res.Steps += "Alterung $($z.ZoneName): $($_.Exception.Message)" } }
            $res.Steps += 'Aufräumen alle 7 Tage' }
        'SpoolerOff' { $shared = @(try { Get-Printer -ErrorAction Stop | Where-Object Shared } catch { }); if ($shared) { throw "Auf $env:COMPUTERNAME sind $($shared.Count) Drucker freigegeben - nicht geändert." }
            $sv = Get-Service Spooler; $res.Before.Status = [string]$sv.Status; $res.Before.StartType = [string]$sv.StartType
            Stop-Service Spooler -Force; Set-Service Spooler -StartupType Disabled; $res.Steps += 'Druckwarteschlange beendet und deaktiviert' }
        default { throw "Unbekannte Korrektur $Fix" }
    }
    [pscustomobject]$res
}

function Invoke-DUAdHealthFix {
    <#
    .SYNOPSIS  Führt die Korrektur zu einem Prüfpunkt der letzten AD-Prüfung aus (Vorschau mit -WhatIf, Sicherung vorher).
    .PARAMETER Id      Prüfpunkt (Spalte Id aus Get-DUAdHealth), z. B. T1, K1, S1.
    .PARAMETER Target  Nur diese Objekte statt aller betroffenen: Name (Anfang, z. B. alt.benutzer, ALT-PC), DN oder Rechner.
    .EXAMPLE   Invoke-DUAdHealthFix -Id P9 -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Id, [string[]]$Target, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $set = Get-DUAdHealthSettings $cfg
    $f = @(Get-DUAdHealth -Cached -Config $cfg | Where-Object { $_.Id -eq $Id })[0]
    if (-not $f) { throw "Prüfpunkt '$Id' nicht in der letzten AD-Prüfung gefunden." }
    if (-not $f.Fix) { throw "Für '$($f.Pruefung)' gibt es keine automatische Korrektur. Empfehlung: $($f.Empfehlung)" }
    if ($f.Geprueft -and ((Get-Date) - $f.Geprueft).TotalHours -gt 24) { Write-Warning "Die letzte AD-Prüfung ist älter als 24 Stunden ($($f.Geprueft)). Besser vorher neu prüfen." }
    $zi = @($f.Ziele); $ob = @($f.Objekte)
    $tg = @(if ($Target) { foreach ($t in $Target) { if ($t -in $zi) { $t } elseif ($ob.Count -eq $zi.Count) { for ($i = 0; $i -lt $ob.Count; $i++) { if ($ob[$i] -like "$t*") { $zi[$i] } } } } } else { $zi }) | Where-Object { $_ } | Select-Object -Unique
    if ($Target -and -not $tg) { throw "Keines der angegebenen Objekte gehört zu '$($f.Pruefung)'." }
    if ($f.Fix -eq 'DisableStale' -and -not $Target) { throw "Inaktive Konten werden nie pauschal deaktiviert. Bitte gezielt auswählen: -Target Name1, Name2 bzw. Get-DUInactiveAccount / Disable-DUInactiveAccount (Benutzer\Inaktive-Konten.cmd)." }
    if ($Target) { $f = $f.PSObject.Copy(); $f.Objekte = @(for ($i = 0; $i -lt $zi.Count; $i++) { if ($zi[$i] -in $tg) { $ob[$i] } }) }
    $plan = @(Get-DUAdHealthFixPlan -Finding $f -Settings $set)
    if (-not $PSCmdlet.ShouldProcess((($plan -join "`n") + "`n"), "$($f.Pruefung) korrigieren", 'AD-Korrektur')) { return }
    $fx = $script:DUAdFixes[$f.Fix]; $res = [ordered]@{ Id = $Id; Fix = $f.Fix; Steps = @(); Backup = $null; Errors = @() }
    if ($fx.Remote) {
        if (-not $tg) { throw 'Keine Zielsysteme.' }
        $out = @(Invoke-DUOnTargets -ComputerName $tg -ScriptBlock $script:AdHealthFixBlock -ArgumentList @($f.Fix, @{ Peers = @($set.NtpServers) }) -Credential $Credential)
        $res.Backup = Save-DUAdSnapshot -Name "AdHealth_$($f.Fix)" -Object @($out | ForEach-Object { $_.Data }) -Config $cfg
        foreach ($o in $out) { if ($o.Ok) { $res.Steps += "$($o.ComputerName): $(@($o.Data.Steps) -join ', ')"; Write-DULog "$($o.ComputerName) : AD-Korrektur $($f.Fix) | $(@($o.Data.Steps) -join ', ')" 'OK' }
            else { $res.Errors += "$($o.ComputerName): $($o.Error)"; Write-DULog "$($o.ComputerName) : AD-Korrektur $($f.Fix) | FEHLER: $($o.Error)" 'ERROR' } }
    }
    else {
        $ctx = Get-DUAdContext
        $snap = { param($dns, $props) @($dns | ForEach-Object { $e = [adsi]"LDAP://$_"; $h = [ordered]@{ Dn = $_ }; foreach ($p in $props) { $h[$p] = @($e.Properties[$p] | ForEach-Object { "$_" }) }; [pscustomobject]$h }) }
        switch ($f.Fix) {
            'RecycleBin' { Assert-DUModule ActiveDirectory
                $fo = Get-ADForest; Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target $fo.Name -Confirm:$false; $res.Steps += "AD-Papierkorb aktiviert ($($fo.Name))" }
            'DisableStale' { $res.Backup = Save-DUAdSnapshot -Name 'AdHealth_DisableStale' -Object (& $snap $tg @('userAccountControl', 'description', 'sAMAccountName')) -Config $cfg
                foreach ($dn in $tg) { try { $e = [adsi]"LDAP://$dn"; $e.Properties['userAccountControl'].Value = ([int]$e.Properties['userAccountControl'][0]) -bor 2
                        $desc = [string]$e.Properties['description'][0]; $e.Properties['description'].Value = ("Deaktiviert durch DomainUpdate am $(Get-Date -Format 'dd.MM.yyyy') (inaktiv). $desc").Trim().Substring(0, [math]::Min(1024, ("Deaktiviert durch DomainUpdate am $(Get-Date -Format 'dd.MM.yyyy') (inaktiv). $desc").Trim().Length))
                        $e.CommitChanges(); $res.Steps += "deaktiviert: $dn"
                        if ($set.DisabledOu) { $e.MoveTo([adsi]"LDAP://$($set.DisabledOu)"); $res.Steps += "  verschoben nach $($set.DisabledOu)" } } catch { $res.Errors += "$dn`: $($_.Exception.Message)" } } }
            'ClearFlags' { $res.Backup = Save-DUAdSnapshot -Name 'AdHealth_ClearFlags' -Object (& $snap $tg @('userAccountControl', 'sAMAccountName')) -Config $cfg
                $mask = 0; foreach ($k in $script:DUUacFlags.Keys) { $mask = $mask -bor $k }
                foreach ($dn in $tg) { try { $e = [adsi]"LDAP://$dn"; $old = [int]$e.Properties['userAccountControl'][0]; $e.Properties['userAccountControl'].Value = $old -band (-bnot $mask); $e.CommitChanges(); $res.Steps += "bereinigt: $dn" }
                    catch { $res.Errors += "$dn`: $($_.Exception.Message) (z. B. leeres Kennwort - erst Kennwort setzen)" } } }
            'Guest' { $res.Backup = Save-DUAdSnapshot -Name 'AdHealth_Guest' -Object (& $snap $tg @('userAccountControl')) -Config $cfg
                foreach ($dn in $tg) { $e = [adsi]"LDAP://$dn"; $e.Properties['userAccountControl'].Value = ([int]$e.Properties['userAccountControl'][0]) -bor 2; $e.CommitChanges(); $res.Steps += "Gastkonto deaktiviert" } }
            'MachineQuota' { $res.Backup = Save-DUAdSnapshot -Name 'AdHealth_MachineQuota' -Object (& $snap @($ctx.Dn) @('ms-DS-MachineAccountQuota')) -Config $cfg
                $e = [adsi]"LDAP://$($ctx.Dn)"; $e.Properties['ms-DS-MachineAccountQuota'].Value = 0; $e.CommitChanges(); $res.Steps += 'MachineAccountQuota = 0' }
            'ProtectedUsers' { $sid = (New-Object Security.Principal.SecurityIdentifier(([adsi]"LDAP://$($ctx.Dn)").Properties['objectSid'][0], 0)).Value
                $g = [adsi]"LDAP://<SID=$sid-525>"; $gdn = [string]$g.Properties['distinguishedName'][0]
                $res.Backup = Save-DUAdSnapshot -Name 'AdHealth_ProtectedUsers' -Object (& $snap @($gdn) @('member')) -Config $cfg
                $ge = [adsi]"LDAP://$gdn"; foreach ($dn in $tg) { try { [void]$ge.Properties['member'].Add($dn); $ge.CommitChanges(); $res.Steps += "aufgenommen: $dn" } catch { $res.Errors += "$dn`: $($_.Exception.Message)" } } }
            'Krbtgt' { $kr = @(Search-DUAd -Base $ctx.Dn -Filter '(sAMAccountName=krbtgt)' -Props 'distinguishedName', 'pwdLastSet')[0]
                $last = ConvertFrom-DUFileTime $kr.pwdLastSet
                if ($last -and ((Get-Date) - $last).TotalHours -lt 10) { throw "Das krbtgt-Kennwort wurde zuletzt am $last geändert. Die nächste Rücksetzung frühestens 10 Stunden danach (Replikation/Ticket-Laufzeit abwarten)." }
                $res.Backup = Save-DUAdSnapshot -Name 'AdHealth_Krbtgt' -Object ([pscustomobject]@{ Dn = $kr.distinguishedName; PwdLastSetVorher = $last }) -Config $cfg
                $chars = [char[]]((33..126) | ForEach-Object { [char]$_ }); $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $b = New-Object byte[] 64; $rng.GetBytes($b)
                $pw = -join ($b | ForEach-Object { $chars[$_ % $chars.Count] })
                ([adsi]"LDAP://$($kr.distinguishedName)").Invoke('SetPassword', $pw); $pw = $null
                $res.Steps += 'krbtgt-Kennwort zurückgesetzt (1. Rücksetzung). Zweite frühestens in 10 Stunden.' }
        }
        foreach ($s in $res.Steps) { Write-DULog "AD-Korrektur $($f.Fix) | $s" 'OK' }; foreach ($e in $res.Errors) { Write-DULog "AD-Korrektur $($f.Fix) | FEHLER: $e" 'ERROR' }
    }
    [pscustomobject]$res
}

function Export-DUAdHealthReport {
    <#
    .SYNOPSIS  Bericht der AD-Prüfung (HTML/PDF/CSV) mit Ampel, Empfehlungen und betroffenen Objekten.
    .EXAMPLE   Export-DUAdHealthReport -Format Html,Pdf -Open
    #>
    [CmdletBinding()]
    param([ValidateSet('Html', 'Pdf', 'Csv')][string[]]$Format = @('Html', 'Csv'), [string]$Path, [switch]$Open, [switch]$Cached, [string]$ConfigPath, [hashtable]$Config, [object]$Data, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $find = @(if ($Data) { Get-DUAdHealth -Data $Data -Config $cfg } elseif ($Cached) { Get-DUAdHealth -Cached -Config $cfg } else { Get-DUAdHealth -Config $cfg -Credential $Credential })
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("AD-Pruefung_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    if ('Csv' -in $Format) {
        $f1 = Join-Path $Path '01_Pruefung.csv'; $find | Select-Object Id, Ampel, Bereich, Pruefung, Wert, Empfehlung, FixText, Skript, Anzahl, Doku | Export-Csv -Path $f1 -Delimiter ';' -NoTypeInformation -Encoding UTF8; $files += $f1
        $f2 = Join-Path $Path '02_Betroffene_Objekte.csv'; @($find | ForEach-Object { $x = $_; @($x.Objekte) | ForEach-Object { [pscustomobject]@{ Id = $x.Id; Pruefung = $x.Pruefung; Ampel = $x.Ampel; Objekt = $_ } } }) | Export-Csv -Path $f2 -Delimiter ';' -NoTypeInformation -Encoding UTF8; $files += $f2
    }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
        $col = @{ Rot = '#EF9A9A'; Gelb = '#FFE082'; 'Grün' = '#A5D6A7'; Info = '#E3F2FD' }
        $cnt = { param($a) @($find | Where-Object Ampel -eq $a).Count }
        $tot = if (& $cnt 'Rot') { 'Rot' } elseif (& $cnt 'Gelb') { 'Gelb' } else { 'Grün' }
        $areas = @('Zeit', 'Sicherung', 'Konten', 'Privilegierte Konten', 'Dienstkonten', 'Protokolle', 'Domänencontroller', 'DNS'); $areas += @($find | ForEach-Object Bereich | Where-Object { $_ -notin $areas } | Select-Object -Unique)
        $sec = foreach ($b in @($areas | Where-Object { $_ -in @($find.Bereich) })) {
            "<h2>$(& $enc $b)</h2><table><tr><th>Ampel</th><th>Prüfung</th><th>Ergebnis</th><th>Empfehlung</th><th>Korrektur / Anleitung</th></tr>" + ((@($find | Where-Object Bereich -eq $b | ForEach-Object {
                $o = @($_.Objekte); $det = if ($o) { "<details><summary>$($o.Count) $(if ($_.Ampel -in 'Rot', 'Gelb') { 'betroffen' } else { 'Einträge' })</summary>$((@($o | Select-Object -First 200 | ForEach-Object { & $enc $_ })) -join '<br>')</details>" } else { '' }
                "<tr><td style='background:$($col[$_.Ampel]);font-weight:600'>$($_.Ampel)</td><td>$(& $enc $_.Pruefung)<br><span class='m'>$($_.Id)</span></td><td>$(& $enc $_.Wert)$det</td><td>$(& $enc $_.Empfehlung)</td><td>$(if ($_.Fix) { 'per Tool möglich<br>' } elseif ($_.Skript) { 'PowerShell-Skript im Tool<br>' })$(if ($_.Doku) { "<a href='$(& $enc $_.Doku)'>Anleitung (Microsoft Learn)</a>" })</td></tr>" })) -join '') + '</table>' }
        $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>AD-Prüfung</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px;width:100%}td,th{border:1px solid #ccc;padding:4px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777;font-size:11px}
.kpi span{display:inline-block;padding:8px 16px;margin-right:8px;border-radius:4px;font-size:16px;font-weight:600}details summary{cursor:pointer;color:#1f4e79}
@media print{body{margin:0;font-size:10px}table{font-size:9px}tr{page-break-inside:avoid}details{display:block}td,span{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>AD-Hygiene und Best Practices</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate - Domäne $(& $enc $env:USERDNSDOMAIN)</p>
<p class="kpi"><span style="background:$($col[$tot])">Gesamt: $tot</span><span style="background:$($col.Rot)">Rot $(& $cnt 'Rot')</span><span style="background:$($col.Gelb)">Gelb $(& $cnt 'Gelb')</span><span style="background:$($col['Grün'])">Grün $(& $cnt 'Grün')</span><span style="background:$($col.Info)">Info $(& $cnt 'Info')</span></p>
$($sec -join "`n")
<p class="m">Korrekturen im Menü Prüfen und Überwachen bzw. mit AD-Hygiene\AD-Korrektur.cmd (immer mit Vorschau, Rückfrage und Sicherung unter Cache\AdBackup). Grundlage: Microsoft-Empfehlungen zur AD-Absicherung und BSI IT-Grundschutz (APP.2.2 Active Directory) als Orientierung.</p>
</body></html>
"@
        $hf = Join-Path $Path 'AD-Pruefung.html'
        [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
        if ('Html' -in $Format) { $files += $hf }
        if ('Pdf' -in $Format) { $ok = $false; try { $files += (ConvertTo-DUPdf -HtmlPath $hf -PdfPath (Join-Path $Path 'AD-Pruefung.pdf')).FullName; $ok = $true } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' }
            if ('Html' -notin $Format) { if ($ok) { Remove-Item -LiteralPath $hf -Force -ErrorAction SilentlyContinue } else { $files += $hf } } }
    }
    if ($Open) { $h = @($files | Where-Object { $_ -like '*.html' -or $_ -like '*.pdf' })[0]; if ($h) { Start-Process $h } }
    Get-Item -LiteralPath $Path
}
