<#
.SYNOPSIS  WinDomain Toolkit: regelmäßige Kopie des Active Directory, ohne Windows Server-Sicherung. Läuft auf einem Domänencontroller.
.DESCRIPTION
    Je Lauf ein Ordner <Ziel>\<DC>\AD_<Zeit> mit AD-Datenbank, Registrierung und SYSVOL (ntdsutil, "Installieren von Medium"), allen
    Gruppenrichtlinien (Backup-GPO), den DNS-Zonen als Text und einer Anleitung zur Wiederherstellung.
    Die Kopie enthält die Kennwort-Hashes aller Konten: Zugriff haben nur SYSTEM und Administratoren. Lässt sich das am Ziel nicht
    einstellen, bricht der Lauf ab, bevor dort Daten liegen.
    Ersetzt keine Systemstatus- oder Abbildsicherung.
      Einrichten  Skript und Einstellungen ablegen, tägliche Aufgabe (SYSTEM) anlegen, erste Kopie sofort
      Jetzt       sofort eine Kopie anlegen
      Stand       nur anzeigen
      Entfernen   Aufgabe, Skript und Einstellungen entfernen, vorhandene Kopien bleiben
      Lauf        Aufruf durch die Aufgabe: legt nur dann eine Kopie an, wenn die letzte alt genug ist
      Kopien      vorhandene Kopien auflisten
      Vergleich   Unterschiede zwischen einer Kopie und dem heutigen Stand (Bereich Gpo, Dns, Objekt oder Skript), ändert nichts
      Zurueck     ausgewählte Unterschiede auf den Stand der Kopie bringen, vorher sichern
    Aufgerufen aus AdBackup.ps1. Rückgabe ist ein Objekt mit Ok, Text und Json.
#>
param(
    [ValidateSet('Stand', 'Einrichten', 'Jetzt', 'Entfernen', 'Lauf', 'Kopien', 'Vergleich', 'Zurueck')][string]$Aktion = 'Stand',
    [string]$Ziel = '', [int]$Tage = 0, [int]$Anzahl = 0, [string]$Uhrzeit = '', [string]$Quelltext = '',
    [string]$Kopie = '', [string]$Bereich = '', [string]$Suche = '', [string]$Auswahl = ''
)
$ErrorActionPreference = 'Stop'
$task = 'WinDomainToolkit-ADSicherung'; $share = 'AD-Sicherung$'
$prog = Join-Path $env:ProgramFiles 'WinDomainToolkit-ADSicherung'; $exe = Join-Path $prog 'AdSicherung.ps1'
$data = Join-Path $env:ProgramData 'WinDomainToolkit-ADSicherung'
$cfgFile = Join-Path $data 'einstellungen.json'; $standFile = Join-Path $data 'stand.json'; $flag = Join-Path $data 'jetzt'
$sys = Join-Path $env:windir 'System32'
$sidSystem = 'S-1-5-18'; $sidAdmins = 'S-1-5-32-544'
$dc = $env:COMPUTERNAME
$rxRun = '^AD_\d{4}-\d{2}-\d{2}_\d{6}$'

function Invoke-Tool([string]$File, [string]$Arguments, [int]$Minutes = 10, [string]$Temp = '') {
    $p = New-Object Diagnostics.Process; $i = $p.StartInfo
    $i.FileName = $File; $i.Arguments = $Arguments; $i.UseShellExecute = $false; $i.CreateNoWindow = $true
    $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true
    if ($Temp) { $i.EnvironmentVariables['TMP'] = $Temp; $i.EnvironmentVariables['TEMP'] = $Temp }
    [void]$p.Start(); $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($Minutes * 60000)) { try { $p.Kill() } catch { }; throw "$(Split-Path $File -Leaf) nach $Minutes Minuten abgebrochen." }
    $p.WaitForExit()
    [pscustomobject]@{ Code = $p.ExitCode; Text = (($o.Result + "`n" + $e.Result) -replace '\s+', ' ').Trim() }
}
function Get-Tail([string]$Text) { if ($Text.Length -gt 300) { '…' + $Text.Substring($Text.Length - 300) } else { $Text } }
function Test-Unc([string]$Path) { $Path.StartsWith('\\') }
function Read-Json([string]$Path) { if (Test-Path -LiteralPath $Path) { [IO.File]::ReadAllText($Path) | ConvertFrom-Json } }
function Write-Json([string]$Path, $Value) { [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Value -Depth 4), (New-Object Text.UTF8Encoding $false)) }
function Get-Utc($Value) { if ($Value -is [datetime]) { $Value.ToUniversalTime() } elseif ($Value) { [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, 'RoundtripKind').ToUniversalTime() } }

function Get-ForeignAccess([string]$Path, [string[]]$Sid) {
    # Wer außer den erlaubten Konten hat Zugriff?
    @((Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        Where-Object { [string]$_.AccessControlType -eq 'Allow' -and $Sid -notcontains [string]$_.IdentityReference.Value } | ForEach-Object { [string]$_.IdentityReference.Value } | Sort-Object -Unique)
}
function Protect-Folder([string]$Path, [string[]]$Sid) {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path | Out-Null }
    $r = Invoke-Tool (Join-Path $sys 'icacls.exe') "`"$Path`" /inheritance:r /grant:r $(($Sid | ForEach-Object { "*${_}:(OI)(CI)F" }) -join ' ')"
    if ($r.Code) { throw "Zugriffsrechte für $Path lassen sich nicht setzen: $(Get-Tail $r.Text)" }
    $f = @(Get-ForeignAccess $Path $Sid); if ($f.Count) { throw "Auf $Path haben weitere Konten Zugriff ($($f -join ', ')). Die Kopie enthält alle Kennwort-Hashes, darum wird sie dort nicht abgelegt." }
}
function Remove-Tree([string]$Path) {
    # rd statt Remove-Item: Pfade in SYSVOL können länger als 260 Zeichen sein
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $long = if (Test-Unc $Path) { '\\?\UNC\' + $Path.Substring(2) } else { '\\?\' + $Path }
    [void](Invoke-Tool (Join-Path $sys 'cmd.exe') "/d /c rd /s /q `"$long`"" 30)
    if (Test-Path -LiteralPath $Path) { throw "$Path lässt sich nicht löschen." }
}
function Get-DcAccount {
    $root = New-Object DirectoryServices.DirectoryEntry "LDAP://localhost/RootDSE"
    $s = New-Object DirectoryServices.DirectorySearcher (New-Object DirectoryServices.DirectoryEntry "LDAP://localhost/$($root.Properties['defaultNamingContext'][0])"), "(&(objectCategory=computer)(sAMAccountName=$dc`$))", @('objectSid', 'primaryGroupID')
    $r = $s.FindOne(); if (-not $r) { throw "Computerkonto $dc`$ nicht im AD gefunden." }
    $sid = New-Object Security.Principal.SecurityIdentifier ([byte[]]$r.Properties['objectsid'][0]), 0
    [pscustomobject]@{ Sid = $sid.Value; Admins = "$($sid.AccountDomainSid.Value)-512"; ReadOnly = ([int]$r.Properties['primarygroupid'][0] -eq 521); Domain = ([string]$root.Properties['defaultNamingContext'][0] -replace '(?i)^DC=|,DC=', '.').Trim('.') }
}
function Assert-Dc {
    if ([int](Get-CimInstance Win32_OperatingSystem).ProductType -ne 2) { throw "$dc ist kein Domänencontroller. Die Kopie lässt sich nur auf einem Domänencontroller anlegen." }
    $a = Get-DcAccount; if ($a.ReadOnly) { throw "$dc ist ein schreibgeschützter Domänencontroller (RODC). Bitte einen anderen wählen." }
    $a
}
function Test-Target([string]$Path) {
    if ($Path -match '["<>|*?%]' -or $Path -match '(^|\\)\.\.?(\\|$)') { throw "Ungültiges Ziel: $Path" }
    if (Test-Unc $Path) { if ($Path -notmatch '^\\\\[^\\\s]+\\[^\\]+(\\[^\\]+)*$') { throw "Ungültige Freigabe: $Path. Beispiel: \\SERVER01\AD-Sicherung" }; return }
    if ($Path -notmatch '^[A-Za-z]:\\[^\\\s:]+(\\[^\\\s:]+)*$') { throw "Ungültiger Ordner: $Path. Beispiel: D:\AD-Sicherung (ohne Leerzeichen, nicht direkt das Laufwerk) oder \\SERVER01\AD-Sicherung" }
    $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($Path.Substring(0, 2))'"
    if (-not $d) { throw "Laufwerk $($Path.Substring(0, 2)) gibt es auf $dc nicht." }
    if ([int]$d.DriveType -eq 4) { throw "$($Path.Substring(0, 2)) ist ein Netzlaufwerk. Bitte den Pfad der Freigabe angeben, zum Beispiel \\SERVER01\AD-Sicherung." }
    if ([int]$d.DriveType -notin 2, 3 -or [string]$d.FileSystem -notin 'NTFS', 'ReFS') { throw "Laufwerk $($Path.Substring(0, 2)) ist kein NTFS- oder ReFS-Laufwerk, Zugriffsrechte wären dort nicht möglich." }
}
function Get-DefaultTarget {
    # Anderes festes NTFS-Laufwerk als das mit Windows und der AD-Datenbank, sonst C:
    $no = @($env:SystemDrive, (Get-DitPath).Substring(0, 2))
    $d = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.FileSystem -in 'NTFS', 'ReFS' -and $no -notcontains $_.DeviceID } | Sort-Object FreeSpace -Descending)[0]
    "$(if ($d) { $d.DeviceID } else { $env:SystemDrive })\AD-Sicherung"
}
function Get-DitPath { [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters').'DSA Database file' }

function Export-Policies([string]$Path, [string]$Server) {
    New-Item -ItemType Directory -Path $Path | Out-Null; Import-Module GroupPolicy
    @(Backup-GPO -All -Path $Path -Server $Server -Comment 'WinDomain Toolkit AD-Sicherung').Count
}
function Export-Zones([string]$Path) {
    New-Item -ItemType Directory -Path $Path | Out-Null; $n = 0
    foreach ($z in @(Get-DnsServerZone | Where-Object { [string]$_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })) {
        # Export-DnsServerZone schreibt nur nach System32\dns und nie über eine vorhandene Datei
        $tmp = "wdt-$([guid]::NewGuid().ToString('n')).dns"; $src = Join-Path (Join-Path $sys 'dns') $tmp
        try { Export-DnsServerZone -Name $z.ZoneName -FileName $tmp; Copy-Item -LiteralPath $src -Destination (Join-Path $Path (($z.ZoneName -replace '[\\/:*?"<>|]', '_') + '.dns')); $n++ }
        finally { Remove-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue }
    }
    $n
}
function Get-Manual([string]$Domain, [string]$Time) {
    @"
AD-Kopie der Domäne $Domain, angelegt am $Time auf $dc
Erzeugt vom WinDomain Toolkit

VERTRAULICH: Active Directory\ntds.dit enthält zusammen mit registry\SYSTEM die Kennwort-Hashes aller Konten der Domäne.
Nie per Mail oder über Cloud-Speicher weitergeben, nie auf einen Arbeitsplatz kopieren.

INHALT
  Medium\Active Directory   AD-Datenbank (Benutzer, Gruppen, Computer, OUs, AD-integrierte DNS-Zonen)
  Medium\registry           Registrierungsteile SYSTEM und SECURITY
  Medium\SYSVOL             Gruppenrichtlinien-Dateien und Anmeldeskripte
  GPO                       jede Gruppenrichtlinie einzeln wiederherstellbar
  DNS                       DNS-Zonen als Textdatei
  info.json                 Zeitpunkt, Größe, Prüfsumme der Datenbank

A) NACHSEHEN, WIE EIN KONTO ODER EINE GRUPPE FRÜHER AUSSAH (ändert nichts am laufenden AD)
  1. Auf einem Domänencontroller PowerShell als Administrator öffnen. Ordner Medium auf ein lokales Laufwerk kopieren, z. B. nach
     D:\AD-Ansicht. Immer mit einer Arbeitskopie arbeiten, nie mit dem Original.
  2. dsamain.exe -dbpath "D:\AD-Ansicht\Active Directory\ntds.dit" -ldapport 51389
     Das Fenster offen lassen.
  3. In einem zweiten PowerShell-Fenster:
     Get-ADUser -Identity NAME -Properties * -Server localhost:51389
     Get-ADGroup -Identity NAME -Properties Member -Server localhost:51389
  4. Im ersten Fenster mit Strg+C beenden und die Arbeitskopie löschen.
  https://learn.microsoft.com/en-us/archive/blogs/poshchap/use-powershell-and-dsamain-exe-to-mount-a-backup-of-ntds-dit
  Gelöschte Konten holt man, wenn eingeschaltet, zuerst aus dem AD-Papierkorb zurück.

EINZELNE DINGE ZURÜCKHOLEN: WinDomain Toolkit ab 5.11, Ueberwachung\AD-Wiederherstellung.cmd oder Menü Prüfen und Überwachen.
Vergleicht diese Kopie mit dem heutigen Stand und holt Ausgewähltes zurück. Von Hand geht es so:

B) EINE GRUPPENRICHTLINIE ZURÜCKHOLEN
  Restore-GPO -Name "NAME DER RICHTLINIE" -Path "<dieser Ordner>\GPO"
  Gelöschte Richtlinie: Verknüpfungen mit OUs danach von Hand neu setzen.

C) DNS-EINTRÄGE NACHSEHEN
  Dateien im Ordner DNS mit dem Editor öffnen.

D) EINEN WEITEREN DOMÄNENCONTROLLER SCHNELLER AUFSETZEN (mindestens ein Domänencontroller läuft noch)
  Beim Heraufstufen "Von Medium installieren" wählen und den Ordner Medium angeben. Die Kopie muss jünger sein als die
  Tombstone-Lebensdauer der Domäne (meist 180 Tage). Den ausgefallenen Domänencontroller vorher aus dem AD entfernen.

WAS DAMIT NICHT GEHT
  Ist KEIN Domänencontroller mehr da, lässt sich die Domäne aus dieser Kopie nicht auf einem von Microsoft beschriebenen Weg
  wiederherstellen. Dafür braucht es eine Abbild- oder Systemstatus-Sicherung eines Domänencontrollers.
  https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-guide
"@ -replace "`r?`n", "`r`n"
}

function New-Copy($Cfg) {
    $acc = Assert-Dc; $unc = Test-Unc $Cfg.Ziel; $notes = @(); $parent = Join-Path $Cfg.Ziel $dc
    $sid = @($sidSystem, $sidAdmins); if ($unc) { $sid += $acc.Sid, $acc.Admins }
    if (-not $unc) { Test-Target $Cfg.Ziel }
    try {
        if (-not (Test-Path -LiteralPath $Cfg.Ziel)) { if ($unc) { throw 'nicht erreichbar oder kein Leserecht' }; Protect-Folder $Cfg.Ziel $sid }
        Protect-Folder $parent $sid
    } catch {
        if (-not $unc) { throw }
        throw "Ziel $($Cfg.Ziel) nicht nutzbar: $($_.Exception.Message) Das Computerkonto $dc`$ braucht dort Vollzugriff, in den Freigabeberechtigungen und auf dem Ordner. Ein NAS ohne Domänenanbindung kann das nicht: dann einen lokalen Ordner als Ziel nehmen."
    }
    $final = Join-Path $parent ('AD_' + (Get-Date -Format 'yyyy-MM-dd_HHmmss')); $open = Join-Path $parent '_laeuft'
    $work = if ($unc) { Join-Path $data 'Arbeit' } else { $open }
    try {
        Remove-Tree $open; Remove-Tree $work   # Reste eines abgebrochenen Laufs
        Protect-Folder $work @($sidSystem, $sidAdmins)
        $need = 2.2 * (Get-Item -LiteralPath (Get-DitPath)).Length + 1GB
        $free = [double](Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($work.Substring(0, 2))'").FreeSpace
        if ($free -lt $need) { throw "Zu wenig Platz auf $($work.Substring(0, 2)): frei $([math]::Round($free / 1GB, 1)) GB, nötig etwa $([math]::Round($need / 1GB, 1)) GB." }

        $med = Join-Path $work 'Medium'; $tmp = Join-Path $work 'Temp'; New-Item -ItemType Directory -Path $tmp | Out-Null
        $r = Invoke-Tool (Join-Path $sys 'ntdsutil.exe') "`"activate instance ntds`" ifm `"create sysvol full $med`" quit quit" 180 $tmp
        $dit = Join-Path $med 'Active Directory\ntds.dit'
        # ntdsutil meldet Fehler nicht zuverlässig über den Rückgabewert: das Ergebnis selbst prüfen
        foreach ($f in $dit, (Join-Path $med 'registry\SYSTEM'), (Join-Path $med 'registry\SECURITY'), (Join-Path $med 'SYSVOL')) { if (-not (Test-Path -LiteralPath $f)) { throw "ntdsutil hat $(Split-Path $f -Leaf) nicht angelegt: $(Get-Tail $r.Text)" } }
        foreach ($f in 'Active Directory', 'registry') { [void](Invoke-Tool (Join-Path $sys 'icacls.exe') "`"$(Join-Path $med $f)`" /reset /T /C /Q") }
        foreach ($f in $dit, (Join-Path $med 'registry\SYSTEM')) { $x = @(Get-ForeignAccess $f @($sidSystem, $sidAdmins)); if ($x.Count) { throw "Auf $(Split-Path $f -Leaf) haben weitere Konten Zugriff: $($x -join ', ')" } }
        $k = Invoke-Tool (Join-Path $sys 'esentutl.exe') "/k `"$dit`" /o" 120 $tmp
        if ($k.Code) { throw "Die kopierte AD-Datenbank ist beschädigt (esentutl $($k.Code)): $(Get-Tail $k.Text)" }
        Remove-Tree $tmp

        $gpo = 0; $dns = 0
        try { $gpo = Export-Policies (Join-Path $work 'GPO') "$dc.$($acc.Domain)" } catch { $notes += "Gruppenrichtlinien nicht einzeln gesichert: $($_.Exception.Message)" }
        if (Get-Service -Name DNS -ErrorAction SilentlyContinue) { try { $dns = Export-Zones (Join-Path $work 'DNS') } catch { $notes += "DNS-Zonen nicht als Text gesichert: $($_.Exception.Message)" } }
        $hash = (Get-FileHash -LiteralPath $dit -Algorithm SHA256).Hash
        [IO.File]::WriteAllText((Join-Path $work 'LIES-MICH.txt'), (Get-Manual $acc.Domain (Get-Date -Format 'dd.MM.yyyy HH:mm')), (New-Object Text.UTF8Encoding $true))
        Write-Json (Join-Path $work 'info.json') ([ordered]@{ Domaene = $acc.Domain; Server = $dc; Zeit = [datetime]::UtcNow.ToString('o'); Windows = [string](Get-CimInstance Win32_OperatingSystem).Version; Datenbank = (Get-Item -LiteralPath $dit).Length; Sha256 = $hash; Gruppenrichtlinien = $gpo; DnsZonen = $dns; Hinweise = @($notes) })
        $mb = [math]::Round((Get-ChildItem -LiteralPath $work -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1MB)
        if ($unc) {
            $r = Invoke-Tool (Join-Path $sys 'robocopy.exe') "`"$work`" `"$open`" /E /COPY:DAT /DCOPY:T /XJ /R:3 /W:10 /NP /NFL /NDL" 240
            if ($r.Code -ge 8) { throw "Übertragung nach $($Cfg.Ziel) fehlgeschlagen (robocopy $($r.Code)): $(Get-Tail $r.Text)" }
            $far = Join-Path $open 'Medium\Active Directory\ntds.dit'
            if ((Get-FileHash -LiteralPath $far -Algorithm SHA256).Hash -ne $hash) { throw "Prüfsumme der Datenbank auf $($Cfg.Ziel) stimmt nicht." }
            $x = @(Get-ForeignAccess $far $sid); if ($x.Count) { throw "Auf die Kopie in $($Cfg.Ziel) haben weitere Konten Zugriff: $($x -join ', ')" }
        }
        Rename-Item -LiteralPath $open -NewName (Split-Path $final -Leaf)
    } finally {
        # Halbfertige Kopien nie liegen lassen
        foreach ($p in @($work, $open | Select-Object -Unique)) { try { Remove-Tree $p } catch { $notes += $_.Exception.Message } }
    }
    # Erst nach einer gelungenen Kopie alte entfernen, und nur Ordner mit eigenem Namen und eigener info.json
    $all = @(Get-ChildItem -LiteralPath $parent -Directory | Where-Object { $_.Name -match $rxRun -and (Test-Path -LiteralPath (Join-Path $_.FullName 'info.json')) } | Sort-Object Name -Descending)
    foreach ($o in @($all | Select-Object -Skip ([math]::Max(2, [int]$Cfg.Anzahl)))) { try { Remove-Tree $o.FullName } catch { $notes += $_.Exception.Message } }
    [pscustomobject]@{ Ordner = $final; MB = $mb; Gpo = $gpo; Dns = $dns; Hinweise = @($notes); Kopien = [math]::Min($all.Count, [math]::Max(2, [int]$Cfg.Anzahl)) }
}

function Start-Run {
    $cfg = Read-Json $cfgFile; if (-not $cfg) { throw 'Nicht eingerichtet.' }
    $old = Read-Json $standFile; $force = Test-Path -LiteralPath $flag
    Remove-Item -LiteralPath $flag -Force -ErrorAction SilentlyContinue
    $last = if ($old) { Get-Utc $old.Erfolg }
    # Täglicher Aufruf: nach einem Fehlschlag folgt so schon am nächsten Tag der nächste Versuch
    if (-not $force -and $last -and ([datetime]::UtcNow - $last).TotalHours -lt 24 * [int]$cfg.Tage - 12) { return }
    $s = [ordered]@{ Server = $dc; Ziel = [string]$cfg.Ziel; Tage = [int]$cfg.Tage; Anzahl = [int]$cfg.Anzahl; Seit = $cfg.Seit; Versuch = ''; Erfolg = $(if ($last) { $last.ToString('o') } else { '' }); Ok = $false; Text = ''; Ordner = $(if ($old) { [string]$old.Ordner } else { '' }); Kopien = $(if ($old) { [int]$old.Kopien } else { 0 }) }
    try {
        $c = New-Copy $cfg
        $s.Ok = $true; $s.Erfolg = [datetime]::UtcNow.ToString('o'); $s.Ordner = $c.Ordner; $s.Kopien = $c.Kopien
        $s.Text = "$($c.MB) MB, $($c.Gpo) Gruppenrichtlinien, $($c.Dns) DNS-Zonen$(if ($c.Hinweise.Count) { '. Hinweis: ' + ($c.Hinweise -join ' ') })"
    } catch { $s.Text = $_.Exception.Message }
    $s.Versuch = [datetime]::UtcNow.ToString('o'); Write-Json $standFile $s
    if (-not $s.Ok) { throw $s.Text }
}
function Start-Now {
    $t0 = [datetime]::UtcNow; [IO.File]::WriteAllText($flag, ''); Start-ScheduledTask -TaskName $task
    $end = $t0.AddMinutes(30)
    while ([datetime]::UtcNow -lt $end) {
        Start-Sleep -Seconds 3
        $s = Read-Json $standFile
        if ($s -and (Get-Utc $s.Versuch) -gt $t0) { return [pscustomobject]@{ Ok = [bool]$s.Ok; Text = $(if ($s.Ok) { "Kopie angelegt: $($s.Ordner) ($($s.Text))" } else { "Kopie fehlgeschlagen: $($s.Text)" }) } }
        if (([datetime]::UtcNow - $t0).TotalSeconds -gt 20 -and [string](Get-ScheduledTask -TaskName $task).State -notin 'Running', 'Queued') {
            $s = Read-Json $standFile; if ($s -and (Get-Utc $s.Versuch) -gt $t0) { continue }
            return [pscustomobject]@{ Ok = $false; Text = "Die Aufgabe $task endete ohne Ergebnis (Rückgabewert $((Get-ScheduledTaskInfo -TaskName $task).LastTaskResult))." }
        }
    }
    [pscustomobject]@{ Ok = $true; Text = 'Die Kopie läuft noch. Ergebnis später mit "Stand" ansehen.' }
}

#region Wiederherstellung (ab v5.11): vergleichen und einzelne Dinge aus einer Kopie zurückholen

$rxCopy = '^([A-Za-z0-9-]{1,15})\\(AD_\d{4}-\d{2}-\d{2}_\d{6})$'
# Nur Angaben, die Menschen pflegen. Kennwörter liest auch die Kopie nicht aus, Sicherheitskennungen und Rechte bleiben am Objekt.
$attrNames = [ordered]@{ displayName = 'Anzeigename'; givenName = 'Vorname'; sn = 'Nachname'; initials = 'Initialen'; description = 'Beschreibung'; sAMAccountName = 'Anmeldename'; userPrincipalName = 'Anmeldename (UPN)'
    mail = 'E-Mail'; proxyAddresses = 'E-Mail-Adressen'; targetAddress = 'Weiterleitung'; telephoneNumber = 'Telefon'; mobile = 'Mobil'; facsimileTelephoneNumber = 'Fax'; ipPhone = 'IP-Telefon'; homePhone = 'Telefon privat'; pager = 'Pager'
    title = 'Position'; department = 'Abteilung'; company = 'Firma'; manager = 'Vorgesetzter'; managedBy = 'Verwaltet von'; physicalDeliveryOfficeName = 'Büro'; streetAddress = 'Straße'; postalCode = 'PLZ'; l = 'Ort'; st = 'Bundesland'; c = 'Land'; co = 'Land (Name)'
    wWWHomePage = 'Webseite'; info = 'Bemerkung'; homeDirectory = 'Basisordner'; homeDrive = 'Basislaufwerk'; profilePath = 'Profilpfad'; scriptPath = 'Anmeldeskript'; userWorkstations = 'Anmelden an'; accountExpires = 'Ablaufdatum'
    employeeID = 'Personalnummer'; employeeNumber = 'Personalnummer 2'; location = 'Standort'; servicePrincipalName = 'Dienstprinzipalnamen' }
1..15 | ForEach-Object { $attrNames["extensionAttribute$_"] = "Zusatzfeld $_" }
$attrDn = 'manager', 'managedBy'
$attrPc = 'description', 'location', 'managedBy'
$classNames = @{ user = 'Benutzer'; inetorgperson = 'Benutzer'; group = 'Gruppe'; computer = 'Computer'; organizationalunit = 'OU'; contact = 'Kontakt' }

function Invoke-AsSystem([string]$File, [string]$Arguments, [int]$Minutes) {
    # Eine Fernsitzung darf nicht auf andere Server zugreifen. SYSTEM geht als Computerkonto ins Netz, das dort ohnehin Zugriff hat.
    $n = "$task-Holen"
    $set = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes $Minutes) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    [void](Register-ScheduledTask -TaskName $n -Action (New-ScheduledTaskAction -Execute $File -Argument $Arguments) -Settings $set -User 'SYSTEM' -RunLevel Highest -Force)
    try {
        $t0 = Get-Date; Start-ScheduledTask -TaskName $n
        do {
            Start-Sleep -Seconds 2; $st = [string](Get-ScheduledTask -TaskName $n).State; $i = Get-ScheduledTaskInfo -TaskName $n
            if (((Get-Date) - $t0).TotalMinutes -gt $Minutes) { throw "Zugriff auf die Freigabe nach $Minutes Minuten abgebrochen." }
        } while ($st -in 'Running', 'Queued' -or ([int64]$i.LastTaskResult -in 267009, 267011 -and ((Get-Date) - $t0).TotalSeconds -lt 60))
        [int64]$i.LastTaskResult
    } finally { try { Stop-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue } catch { }; Unregister-ScheduledTask -TaskName $n -Confirm:$false }
}
function Copy-In([string]$From, [string]$To, [string]$Options) {
    $a = "`"$From`" `"$To`" $Options /R:2 /W:5 /NP /NFL /NDL"; $exeRc = Join-Path $sys 'robocopy.exe'
    $code = if ((Test-Unc $From) -and -not (Test-Path -LiteralPath $From)) { Invoke-AsSystem $exeRc $a 240 } else { (Invoke-Tool $exeRc $a 240).Code }
    if ($code -ge 8 -or $code -lt 0) { throw "Lesen aus $From fehlgeschlagen (robocopy $code). Die Freigabe muss erreichbar sein, das Computerkonto $dc`$ braucht dort Zugriff." }
}
function Get-RestoreTarget {
    $z = $Ziel.Trim().TrimEnd('\'); if (-not $z) { $o = Read-Json $cfgFile; if (-not $o) { throw 'Auf diesem Domänencontroller ist keine AD-Kopie eingerichtet. Bitte den Ordner mit den Kopien angeben.' }; $z = [string]$o.Ziel }
    Test-Target $z; $z
}
function Get-CopyList([string]$Root, [string]$Work) {
    $dir = $Root
    if (Test-Unc $Root) { $dir = Join-Path $Work 'Liste'; Copy-In $Root $dir 'info.json /S /LEV:3' }
    elseif (-not (Test-Path -LiteralPath $Root)) { throw "Ordner $Root nicht gefunden." }
    foreach ($s in @(Get-ChildItem -LiteralPath $dir -Directory)) {
        foreach ($k in @(Get-ChildItem -LiteralPath $s.FullName -Directory -ErrorAction SilentlyContinue | Where-Object { "$($s.Name)\$($_.Name)" -match $rxCopy })) {
            $i = Read-Json (Join-Path $k.FullName 'info.json'); if (-not $i) { continue }
            [pscustomobject]@{ Kopie = "$($s.Name)\$($k.Name)"; Zeit = (Get-Utc $i.Zeit).ToLocalTime().ToString('dd.MM.yyyy HH:mm'); Domaene = [string]$i.Domaene; Gruppenrichtlinien = [int]$i.Gruppenrichtlinien; DnsZonen = [int]$i.DnsZonen; MB = [math]::Round([double]$i.Datenbank / 1MB); Ordner = "$Root\$($s.Name)\$($k.Name)"; Sort = $k.Name; Sha256 = [string]$i.Sha256 }
        }
    }
}
function Open-Part([string]$Part) {
    # Teil einer Kopie als Arbeitskopie holen: das Original bleibt immer unberührt
    if ($Kopie -notmatch $rxCopy) { throw 'Kopie nicht angegeben oder Name ungültig.' }
    $root = Get-RestoreTarget
    $i = @(Get-CopyList $root $work | Where-Object { $_.Kopie -eq $Kopie })[0]
    if (-not $i) { throw "Kopie $Kopie nicht gefunden unter $root." }
    if ($i.Domaene -ne $acc.Domain) { throw "Die Kopie stammt aus der Domäne $($i.Domaene), dieser Server gehört zu $($acc.Domain)." }
    $src = Join-Path $i.Ordner $Part; $dst = Join-Path $work 'Kopie'
    if (-not (Test-Unc $src)) {
        if (-not (Test-Path -LiteralPath $src)) { throw "In der Kopie fehlt $Part." }
        $need = 1.2 * [double](Get-ChildItem -LiteralPath $src -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum + 500MB
    } else { $need = 1.2MB * $i.MB + 500MB }
    $free = [double](Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($work.Substring(0, 2))'").FreeSpace
    if ($free -lt $need) { throw "Zu wenig Platz auf $($work.Substring(0, 2)) für die Arbeitskopie: frei $([math]::Round($free / 1GB, 1)) GB, nötig etwa $([math]::Round($need / 1GB, 1)) GB." }
    Copy-In $src $dst '/E /COPY:DT /DCOPY:T /XJ'
    if (@(Get-ChildItem -LiteralPath $dst -Force).Count -eq 0) { throw "In der Kopie ist $Part leer." }
    [pscustomobject]@{ Path = $dst; Info = $i }
}
function New-Diff([string]$Key, [string]$Art, [string]$Name, [string]$Zustand, [string]$Details, [bool]$Machbar = $true) { [pscustomobject]@{ Schluessel = $Key; Art = $Art; Name = $Name; Zustand = $Zustand; Details = $Details; Machbar = $Machbar } }
function Get-Before([string]$Sub) { Protect-Folder $before @($sidSystem, $sidAdmins); $p = Join-Path $before $stamp; if (-not (Test-Path -LiteralPath $p)) { [void](New-Item -ItemType Directory -Path $p) }; $p = Join-Path $p $Sub; if (-not (Test-Path -LiteralPath $p)) { [void](New-Item -ItemType Directory -Path $p) }; $p }

#--- Gruppenrichtlinien
function Read-GpoCopy([string]$Path) {
    foreach ($d in @(Get-ChildItem -LiteralPath $Path -Directory | Where-Object { $_.Name -match '^\{[0-9A-Fa-f-]{36}\}$' })) {
        $f = Join-Path $d.FullName 'bkupInfo.xml'; $rf = Join-Path $d.FullName 'gpreport.xml'; if (-not (Test-Path -LiteralPath $f)) { continue }
        $b = New-Object Xml.XmlDocument; $b.Load($f); $x = { param($n) $e = $b.SelectSingleNode("//*[local-name()='$n']"); if ($e) { $e.InnerText.Trim() } else { '' } }
        $o = [pscustomobject]@{ Id = (& $x 'ID'); Guid = (& $x 'GPOGuid').Trim('{}').ToLowerInvariant(); Name = (& $x 'GPODisplayName'); C = -1; U = -1; Links = @() }
        if (Test-Path -LiteralPath $rf) {
            $r = New-Object Xml.XmlDocument; $r.Load($rf)
            foreach ($s in @('C', 'Computer'), @('U', 'User')) { $e = $r.SelectSingleNode("/*/*[local-name()='$($s[1])']/*[local-name()='VersionDirectory']"); if ($e) { $o.($s[0]) = [int]$e.InnerText } }
            $o.Links = @($r.SelectNodes("/*/*[local-name()='LinksTo']") | ForEach-Object { $l = $_; $g = { param($n) $e = $l.SelectSingleNode("*[local-name()='$n']"); if ($e) { $e.InnerText } else { '' } }; [pscustomobject]@{ Path = (& $g 'SOMPath'); On = ((& $g 'Enabled') -ne 'false'); Force = ((& $g 'NoOverride') -eq 'true') } })
        }
        $o
    }
}
function Compare-Gpo($Old, $Live) {
    $h = @{}; foreach ($g in $Live) { $h[([string]$g.Id).Trim('{}').ToLowerInvariant()] = $g }
    foreach ($o in $Old) {
        $l = $h[$o.Guid]; $links = @($o.Links | ForEach-Object { "$($_.Path)$(if (-not $_.On) { ' (aus)' })" }) -join '; '
        if (-not $l) { New-Diff "G|$($o.Guid)" 'Gruppenrichtlinie' $o.Name 'fehlt' "Verknüpfungen in der Kopie: $(if ($links) { $links } else { 'keine' })" }
        elseif (([int]$l.Computer.DSVersion -ne $o.C -or [int]$l.User.DSVersion -ne $o.U) -and $o.C -ge 0) { New-Diff "G|$($o.Guid)" 'Gruppenrichtlinie' $o.Name 'geändert' "Version Computer $($o.C) (jetzt $($l.Computer.DSVersion)), Benutzer $($o.U) (jetzt $($l.User.DSVersion)), zuletzt geändert $(([datetime]$l.ModificationTime).ToString('dd.MM.yyyy HH:mm')). Alle Einstellungen dieser Richtlinie gehen auf den Stand der Kopie zurück, Verknüpfungen bleiben." }
        elseif ([string]$l.DisplayName -ne $o.Name) { New-Diff "G|$($o.Guid)" 'Gruppenrichtlinie' $o.Name 'umbenannt' "Heißt jetzt $($l.DisplayName)." }
    }
}
function Restore-Policy($O, [bool]$Missing, [string]$Path) {
    $notes = @()
    if (-not $Missing) { $b = Get-Before 'GPO'; [void](Backup-GPO -Guid $O.Guid -Path $b -Server $fqdn -Comment 'vor Wiederherstellung'); $notes += "Bisheriger Stand gesichert in $b." }
    [void](Restore-GPO -BackupId ([guid]$O.Id) -Path $Path -Server $fqdn)
    if ($Missing) {
        $c = New-Ldap 389
        try {
            foreach ($l in $O.Links) {
                $dn = @(Find-Som $c $l.Path)
                if ($dn.Count -ne 1) { $notes += "Verknüpfung mit $($l.Path) bitte von Hand setzen."; continue }
                try { [void](New-GPLink -Guid $O.Guid -Target $dn[0] -LinkEnabled $(if ($l.On) { 'Yes' } else { 'No' }) -Enforced $(if ($l.Force) { 'Yes' } else { 'No' }) -Server $fqdn); $notes += "Verknüpft mit $($l.Path), Reihenfolge prüfen." } catch { $notes += "Verknüpfung mit $($l.Path): $($_.Exception.Message)" }
            }
        } finally { $c.Dispose() }
    }
    "Zurückgeholt. $($notes -join ' ')".Trim()
}
function Find-Som($Conn, [string]$Canonical) {
    # "firma.local/OU/Unter-OU" -> DN. Schrägstriche im Namen stehen als \/ darin.
    if (-not $som.Count) { foreach ($e in @(Find-Ldap $Conn $base '(|(objectCategory=organizationalUnit)(objectClass=domainDNS))' @('canonicalName') 'Subtree')) { $n = @(Get-Values $e 'canonicalName')[0]; if ($n) { $som[$n.TrimEnd('/')] = $e.DistinguishedName } } }
    $som[$Canonical.TrimEnd('/')]
}

#--- DNS
function Split-Zone([string]$Text) {
    # Eine Zeile je Eintrag, Klammern über mehrere Zeilen zusammengefasst; Kommentare fallen weg, Text in Anführungszeichen bleibt zusammen
    $out = New-Object Collections.Generic.List[object]; $tok = New-Object Collections.Generic.List[string]; $depth = 0; $blank = $false
    foreach ($line in ($Text -split "`r?`n")) {
        if (-not $depth) { $tok = New-Object Collections.Generic.List[string]; $blank = $line -match '^\s' }
        foreach ($m in [regex]::Matches($line, '"(?:[^"\\]|\\.)*"|;.*$|[()]|[^\s;()"]+')) {
            $v = $m.Value
            if ($v[0] -eq ';') { break } elseif ($v -eq '(') { $depth++ } elseif ($v -eq ')') { if ($depth) { $depth-- } } else { $tok.Add($v) }
        }
        if (-not $depth -and $tok.Count) { $out.Add([pscustomobject]@{ Blank = $blank; Tok = $tok.ToArray() }) }
    }
    $out
}
function Read-Zone([string]$Zone, [string]$Text) {
    $z = $Zone.ToLowerInvariant().TrimEnd('.'); $last = '@'
    $abs = { param([string]$n) $n = $n.ToLowerInvariant(); if ($n -eq '@') { "$z." } elseif ($n.EndsWith('.')) { $n } else { "$n.$z." } }
    foreach ($l in @(Split-Zone $Text)) {
        $t = @($l.Tok); $i = 0
        if ($t[0] -like '$*') { if ($t[0] -eq '$TTL') { continue }; throw "Zonendatei $Zone enthält $($t[0]), das kann diese Fassung nicht lesen." }
        if (-not $l.Blank) { $last = $t[0].ToLowerInvariant(); $i = 1; if ($last -eq "$z.") { $last = '@' } elseif ($last.EndsWith(".$z.")) { $last = $last.Substring(0, $last.Length - $z.Length - 2) } }
        $age = $false; $ttl = ''
        while ($i -lt $t.Count -and ($t[$i] -match '^\[AGE:\d+\]$' -or $t[$i] -match '^\d+$' -or $t[$i] -eq 'IN')) { if ($t[$i] -like '`[AGE*') { $age = $t[$i] -ne '[AGE:0]' } elseif ($t[$i] -ne 'IN') { $ttl = $t[$i] }; $i++ }
        if ($i -ge $t.Count - 1) { continue }
        $ty = $t[$i].ToUpperInvariant(); $d = @($t[($i + 1)..($t.Count - 1)]); $ok = $true
        $data = switch ($ty) {
            'A' { ([ipaddress]$d[0]).ToString() } 'AAAA' { ([ipaddress]$d[0]).ToString() } { $_ -in 'CNAME', 'PTR' } { & $abs $d[0] }
            'MX' { "$($d[0]) $(& $abs $d[1])" } 'SRV' { "$($d[0]) $($d[1]) $($d[2]) $(& $abs $d[3])" }
            'TXT' { if ($d.Count -gt 1) { $ok = $false }; (@($d | ForEach-Object { $_.Trim('"') }) -join ' | ') } default { '' }
        }
        if ($data -eq '') { continue }
        [pscustomobject]@{ Name = $last; Type = $ty; Data = [string]$data; Age = $age; Ttl = $ttl; Ok = $ok }
    }
}
function Compare-Zone([string]$Zone, $Old, $New) {
    $n = @{}; foreach ($r in $New) { $k = "$($r.Name)|$($r.Type)"; if (-not $n[$k]) { $n[$k] = @() }; $n[$k] += $r }
    # Dynamische Einträge tragen die Computer selbst ein, alte Adressen wären falsch: nur feste Einträge vergleichen
    foreach ($g in @($Old | Where-Object { -not $_.Age } | Group-Object { "$($_.Name)|$($_.Type)" })) {
        $have = @($n[$g.Name] | Where-Object { $_ }); $want = @($g.Group | ForEach-Object { $_.Data } | Sort-Object -Unique); $now = @($have | ForEach-Object { $_.Data } | Sort-Object -Unique)
        if (-not @($want | Where-Object { $now -cnotcontains $_ }).Count) { continue }
        $f = $g.Group[0]; $ok = -not @(@($g.Group) + $have | Where-Object { -not $_.Ok }).Count
        New-Diff "D|$Zone|$($g.Name)" "DNS $($f.Type)" $(if ($f.Name -eq '@') { $Zone } else { "$($f.Name).$Zone" }) $(if ($have.Count) { 'geändert' } else { 'fehlt' }) "Kopie: $($want -join ', ')$(if ($have.Count) { "; jetzt: $($now -join ', ') (wird ersetzt)" })$(if (-not $ok) { '. Mehrteiliger Text, bitte von Hand eintragen.' })" $ok
    }
}
function Get-ZoneCopies([string]$Path) {
    foreach ($f in @(Get-ChildItem -LiteralPath $Path -Filter '*.dns' -File)) {
        $txt = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::Default)
        $m = [regex]::Match($txt, '(?im)^;\s+Database file \S+ for (?:Default zone scope in zone )?(\S+?)\.?(?: zone\.?)?\s*$')
        [pscustomobject]@{ Zone = $(if ($m.Success) { $m.Groups[1].Value } else { $f.BaseName }); File = $f.FullName; Text = $txt }
    }
}
function Get-RecordData($R) {
    $d = $R.RecordData
    switch ([string]$R.RecordType) { 'A' { $d.IPv4Address.ToString() } 'AAAA' { $d.IPv6Address.ToString() } 'CNAME' { ([string]$d.HostNameAlias).ToLowerInvariant() } 'PTR' { ([string]$d.PtrDomainName).ToLowerInvariant() }
        'MX' { "$($d.Preference) $(([string]$d.MailExchange).ToLowerInvariant())" } 'SRV' { "$($d.Priority) $($d.Weight) $($d.Port) $(([string]$d.DomainName).ToLowerInvariant())" } 'TXT' { [string]$d.DescriptiveText } default { '' } }
}
function Restore-Record([string]$Zone, $Old, $New) {
    $f = $Old[0]; $want = @($Old | Where-Object { -not $_.Age } | ForEach-Object { $_.Data } | Sort-Object -Unique)
    $live = @(Get-DnsServerResourceRecord -ZoneName $Zone -Name $f.Name -RRType $f.Type -Node -ErrorAction SilentlyContinue)
    if ($live.Count) { Add-Content -LiteralPath (Join-Path (Get-Before 'DNS') 'vorher.txt') -Encoding UTF8 -Value @($live | ForEach-Object { "$Zone`t$($f.Name)`t$($f.Type)`t$(Get-RecordData $_)" }) }
    $add = {
        foreach ($r in $Old | Where-Object { -not $_.Age }) {
            if (@($live | Where-Object { (Get-RecordData $_) -ceq $r.Data }).Count) { continue }
            $p = @{ ZoneName = $Zone; Name = $r.Name }; if ($r.Ttl) { $p.TimeToLive = [timespan]::FromSeconds([double]$r.Ttl) }; $v = $r.Data -split ' '
            switch ($r.Type) { 'A' { $p.A = $true; $p.IPv4Address = $r.Data } 'AAAA' { $p.AAAA = $true; $p.IPv6Address = $r.Data } 'CNAME' { $p.CName = $true; $p.HostNameAlias = $r.Data } 'PTR' { $p.Ptr = $true; $p.PtrDomainName = $r.Data }
                'MX' { $p.MX = $true; $p.Preference = [int]$v[0]; $p.MailExchange = $v[1] } 'SRV' { $p.Srv = $true; $p.Priority = [int]$v[0]; $p.Weight = [int]$v[1]; $p.Port = [int]$v[2]; $p.DomainName = $v[3] } 'TXT' { $p.Txt = $true; $p.DescriptiveText = $r.Data } }
            Add-DnsServerResourceRecord @p
        }
    }
    $del = { foreach ($x in @($live | Where-Object { $want -cnotcontains (Get-RecordData $_) })) { Remove-DnsServerResourceRecord -ZoneName $Zone -InputObject $x -Force } }
    # Ein CNAME duldet keinen zweiten Eintrag neben sich: erst entfernen. Sonst erst eintragen, damit der Name nie leer ist.
    if ($f.Type -eq 'CNAME') { & $del; & $add } else { & $add; & $del }
    "Eingetragen: $($want -join ', ')."
}
function Restore-Zone([string]$Zone, [string]$File) {
    $n = "wdt-$([guid]::NewGuid().ToString('n')).dns"; $f = Join-Path (Join-Path $sys 'dns') $n; Copy-Item -LiteralPath $File -Destination $f
    try {
        Add-DnsServerPrimaryZone -Name $Zone -ZoneFile $n -LoadExisting
        ConvertTo-DnsServerPrimaryZone -Name $Zone -ReplicationScope $(if ($Zone -like '_msdcs.*') { 'Forest' } else { 'Domain' }) -Force
        Set-DnsServerPrimaryZone -Name $Zone -DynamicUpdate Secure
    } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    'Zone aus der Kopie angelegt, im AD gespeichert, nur sichere dynamische Updates. Alte Computereinträge erneuern sich von selbst.'
}

#--- Anmeldeskripte
function Get-ScriptFiles([string]$Root) {
    $h = @{}; if (-not $Root -or -not (Test-Path -LiteralPath $Root)) { return $h }
    $r = (Get-Item -LiteralPath $Root).FullName.TrimEnd('\', '/')
    foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -File -Force)) { $h[$f.FullName.Substring($r.Length + 1)] = $f }
    $h
}
function Compare-Scripts($Old, $Live) {
    foreach ($k in @($Old.Keys | Sort-Object)) {
        $o = $Old[$k]; $l = $Live[$k]
        if (-not $l) { New-Diff "S|$k" 'Anmeldeskript' $k 'fehlt' "Stand $($o.LastWriteTime.ToString('dd.MM.yyyy HH:mm')), $($o.Length) Byte" }
        elseif ($o.Length -ne $l.Length -or (Get-FileHash -LiteralPath $o.FullName).Hash -ne (Get-FileHash -LiteralPath $l.FullName).Hash) { New-Diff "S|$k" 'Anmeldeskript' $k 'geändert' "Kopie $($o.LastWriteTime.ToString('dd.MM.yyyy HH:mm')), jetzt $($l.LastWriteTime.ToString('dd.MM.yyyy HH:mm')) (wird ersetzt)" }
    }
}

#--- AD-Objekte
function New-Ldap([int]$Port) {
    Add-Type -AssemblyName System.DirectoryServices.Protocols
    $c = New-Object DirectoryServices.Protocols.LdapConnection (New-Object DirectoryServices.Protocols.LdapDirectoryIdentifier 'localhost', $Port), $null, ([DirectoryServices.Protocols.AuthType]::Negotiate)
    $c.SessionOptions.ProtocolVersion = 3; $c.SessionOptions.ReferralChasing = 'None'; $c.Timeout = [timespan]::FromMinutes(5)
    if ($Port -eq 389) { $c.SessionOptions.Signing = $true; $c.SessionOptions.Sealing = $true }
    $c.Bind(); $c
}
function Find-Ldap($Conn, [string]$Dn, [string]$Query, [string[]]$Attributes, [string]$Scope, [switch]$Deleted) {
    $q = New-Object DirectoryServices.Protocols.SearchRequest $Dn, $Query, $Scope, $Attributes
    $page = New-Object DirectoryServices.Protocols.PageResultRequestControl 500; [void]$q.Controls.Add($page)
    if ($Deleted) { [void]$q.Controls.Add((New-Object DirectoryServices.Protocols.ShowDeletedControl)) }
    do {
        $r = $Conn.SendRequest($q); foreach ($e in $r.Entries) { $e }
        $pc = @($r.Controls | Where-Object { $_ -is [DirectoryServices.Protocols.PageResultResponseControl] })[0]
        $page.Cookie = if ($pc) { $pc.Cookie } else { [byte[]]@() }
    } while ($page.Cookie.Length)
}
function Get-Values($Entry, [string]$Name) { if ($Entry.Attributes.Contains($Name)) { @($Entry.Attributes[$Name].GetValues([string])) } }
function Read-Objects($Conn, [string]$Dn) {
    $h = @{}; $a = @($attrNames.Keys) + 'objectGUID', 'objectClass', 'name', 'memberOf', 'gPLink', 'gPOptions'
    foreach ($e in @(Find-Ldap $Conn $Dn '(|(objectCategory=person)(objectCategory=group)(objectCategory=computer)(objectCategory=organizationalUnit))' $a 'Subtree')) {
        $g = New-Object Guid (, [byte[]]$e.Attributes['objectGUID'].GetValues([byte[]])[0]); $v = @{}
        foreach ($n in $a) { if ($n -notin 'objectGUID', 'objectClass', 'name') { $x = @(Get-Values $e $n); if ($x.Count) { $v[$n] = $x } } }
        # Beides heißt "läuft nie ab"
        if ($v['accountExpires'] -and $v['accountExpires'][0] -in '0', '9223372036854775807') { $v.Remove('accountExpires') }
        $h[$g.ToString()] = [pscustomobject]@{ Guid = $g; Dn = [string]$e.DistinguishedName; Class = ([string]@(Get-Values $e 'objectClass')[-1]).ToLowerInvariant(); Name = [string]@(Get-Values $e 'name')[0]; V = $v }
    }
    $h
}
function Get-DnMap($Objects) { $h = @{}; foreach ($k in $Objects.Keys) { $h[$Objects[$k].Dn] = $k }; $h }
function Get-ParentDn([string]$Dn) { ($Dn -split '(?<!\\),', 2)[1] }
function Get-OuPath([string]$Dn) { $p = @(($Dn -split '(?<!\\),') | Where-Object { $_ -notmatch '^DC=' } | ForEach-Object { $_ -replace '^[A-Za-z]+=' -replace '\\(.)', '$1' }); [array]::Reverse($p); $p -join '/' }
function Get-Wanted($O, [string]$Name, $OldMap, $Live) {
    # Werte der Kopie, Verweise auf andere Objekte auf deren heutigen Namen umgeschrieben
    $v = @($O.V[$Name]); if ($attrDn -notcontains $Name) { return $v }
    foreach ($d in $v) { $g = $OldMap[$d]; if ($g -and $Live[$g]) { $Live[$g].Dn } }
}
function Compare-Objects($Old, $Live) {
    $om = Get-DnMap $Old; $lm = Get-DnMap $Live
    foreach ($k in @($Old.Keys | Sort-Object { $Old[$_].Dn.Length }, { $Old[$_].Dn })) {
        $o = $Old[$k]; $l = $Live[$k]; $art = $classNames[$o.Class]; if (-not $art) { continue }; $where = Get-OuPath (Get-ParentDn $o.Dn)
        $groups = @($o.V['memberOf'] | Where-Object { $_ } | ForEach-Object { $om[$_] } | Where-Object { $_ })
        if (-not $l) {
            $n = @($Old.Values | Where-Object { $_.Dn.EndsWith(",$($o.Dn)") }).Count
            New-Diff "O|$k" $art $o.Name 'gelöscht' "Lag in $(if ($where) { $where } else { 'der Domäne' })$(if ($groups.Count) { ", Gruppen: $(@($groups | ForEach-Object { $Old[$_].Name } | Sort-Object) -join ', ')" })$(if ($n) { ", darin $n $(if ($n -eq 1) { 'weiteres Objekt' } else { 'weitere Objekte' }) (einzeln auswählen)" })"
            continue
        }
        foreach ($a in $attrNames.Keys) {
            if (($o.Class -eq 'computer' -and $attrPc -notcontains $a) -or -not $o.V[$a]) { continue }
            $w = @(Get-Wanted $o $a $om $Live | Sort-Object); $now = @($l.V[$a] | Where-Object { $_ } | Sort-Object)
            if (-not $w.Count -or ($w -join "`n") -ceq ($now -join "`n")) { continue }
            $show = { param($x) if ($a -eq 'accountExpires' -and $x) { [datetime]::FromFileTimeUtc([int64]$x[0]).ToLocalTime().ToString('dd.MM.yyyy') } elseif ($attrDn -contains $a) { @($x | ForEach-Object { ($_ -split '(?<!\\),', 2)[0] -replace '^CN=' }) -join ', ' } else { $x -join ', ' } }
            New-Diff "A|$k|$a" $art $l.Name 'geändert' "$($attrNames[$a]): Kopie $(& $show $w); jetzt $(if ($now.Count) { & $show $now } else { 'leer' })"
        }
        $has = @($l.V['memberOf'] | Where-Object { $_ } | ForEach-Object { $lm[$_] })
        foreach ($g in $groups) { if ($Live[$g] -and $has -notcontains $g) { New-Diff "M|$g|$k" 'Mitgliedschaft' $l.Name 'fehlt' "$art war Mitglied der Gruppe $($Live[$g].Name)" } }
    }
}
function Edit-Ldap($Conn, [string]$Dn, [string]$Operation, [string]$Name, [string[]]$Values) {
    $m = New-Object DirectoryServices.Protocols.DirectoryAttributeModification; $m.Name = $Name; $m.Operation = $Operation; foreach ($v in $Values) { [void]$m.Add($v) }
    $q = New-Object DirectoryServices.Protocols.ModifyRequest; $q.DistinguishedName = $Dn; [void]$q.Modifications.Add($m)
    if ($Operation -eq 'Add') { [void]$q.Controls.Add((New-Object DirectoryServices.Protocols.PermissiveModifyControl)) }
    [void]$Conn.SendRequest($q)
}
function Test-RecycleBin($Conn) {
    $cfgDn = @(Get-Values @(Find-Ldap $Conn '' '(objectClass=*)' @('configurationNamingContext') 'Base')[0] 'configurationNamingContext')[0]
    $e = @(Find-Ldap $Conn "CN=Partitions,$cfgDn" '(objectClass=*)' @('msDS-EnabledFeature') 'Base')[0]
    [bool]@(Get-Values $e 'msDS-EnabledFeature' | Where-Object { $_ -like 'CN=Recycle Bin Feature,*' }).Count
}
function Restore-Object($Conn, $O, $Old, $Live, $OldMap) {
    $hex = -join ($O.Guid.ToByteArray() | ForEach-Object { '\' + $_.ToString('x2') })
    $del = @(Find-Ldap $Conn $base "(&(isDeleted=TRUE)(objectGUID=$hex))" @('isRecycled', 'lastKnownParent') 'Subtree' -Deleted)[0]
    if (-not $del) { throw 'Im AD endgültig gelöscht, nicht mehr zurückzuholen. Neu anlegen gibt eine neue Kennung (SID), Rechte und Gruppen sind dann neu zu vergeben.' }
    # Ohne Papierkorb trägt auch ein wiederherstellbares Objekt isRecycled, nur mit Papierkorb heißt es "abgelaufen"
    if (@(Get-Values $del 'isRecycled')[0] -eq 'TRUE' -and (Test-RecycleBin $Conn)) { throw 'Die Frist des AD-Papierkorbs ist abgelaufen, nicht mehr zurückzuholen.' }
    $pg = $OldMap[(Get-ParentDn $O.Dn)]; $parent = if ($pg) { if ($Live[$pg]) { $Live[$pg].Dn } } else { Get-ParentDn $O.Dn }
    if (-not $parent) { throw "Die OU $($Old[$pg].Name) ist auch gelöscht. Bitte zuerst oder zusammen mit ihr zurückholen." }
    $dn = "$(($O.Dn -split '(?<!\\),', 2)[0]),$parent"
    $q = New-Object DirectoryServices.Protocols.ModifyRequest; $q.DistinguishedName = $del.DistinguishedName
    $m1 = New-Object DirectoryServices.Protocols.DirectoryAttributeModification; $m1.Name = 'isDeleted'; $m1.Operation = 'Delete'
    $m2 = New-Object DirectoryServices.Protocols.DirectoryAttributeModification; $m2.Name = 'distinguishedName'; $m2.Operation = 'Replace'; [void]$m2.Add($dn)
    [void]$q.Modifications.Add($m1); [void]$q.Modifications.Add($m2); [void]$q.Controls.Add((New-Object DirectoryServices.Protocols.ShowDeletedControl))
    [void]$Conn.SendRequest($q)
    $e = @(Find-Ldap $Conn $dn '(objectClass=*)' (@($attrNames.Keys) + 'memberOf', 'gPLink', 'gPOptions', 'userAccountControl', 'pwdLastSet') 'Base')[0]
    $Live[$O.Guid.ToString()] = [pscustomobject]@{ Guid = $O.Guid; Dn = $dn; Class = $O.Class; Name = $O.Name; V = @{} }
    $notes = @(); $set = 0; $lost = -not (Get-Values $e 'pwdLastSet') -or @(Get-Values $e 'pwdLastSet')[0] -eq '0'
    foreach ($a in @($attrNames.Keys) + 'gPLink', 'gPOptions') {
        if (-not $O.V[$a] -or ($a -like 'gP*' -and $O.Class -ne 'organizationalunit') -or @(Get-Values $e $a).Count) { continue }
        $w = @(Get-Wanted $O $a $OldMap $Live); if (-not $w.Count) { continue }
        try { Edit-Ldap $Conn $dn 'Replace' $a $w; $set++ } catch { $notes += "$(if ($attrNames[$a]) { $attrNames[$a] } else { $a }) nicht gesetzt ($($_.Exception.Message))." }
    }
    # Mitgliedschaften in beide Richtungen: Gruppen dieses Objekts, und Mitglieder, falls es selbst eine Gruppe ist
    $mem = @(Get-Values $e 'memberOf'); $n = 0
    foreach ($g in @($O.V['memberOf'] | Where-Object { $_ })) { $x = $OldMap[$g]; if (-not $x -or -not $Live[$x] -or $mem -contains $Live[$x].Dn) { continue }; try { Edit-Ldap $Conn $Live[$x].Dn 'Add' 'member' @($dn); $n++ } catch { $notes += "Gruppe $($Live[$x].Name): $($_.Exception.Message)" } }
    if ($O.Class -eq 'group') { foreach ($k in @($Old.Keys | Where-Object { @($Old[$_].V['memberOf']) -contains $O.Dn })) { if ($Live[$k]) { try { Edit-Ldap $Conn $dn 'Add' 'member' @($Live[$k].Dn); $n++ } catch { $notes += "Mitglied $($Live[$k].Name): $($_.Exception.Message)" } } } }
    if ($O.Class -in 'user', 'inetorgperson' -and ([int]@(Get-Values $e 'userAccountControl')[0] -band 2)) { $notes += if ($lost) { 'Das Konto ist deaktiviert und ohne Kennwort: neues Kennwort setzen, dann aktivieren.' } else { 'Das Konto ist deaktiviert.' } }
    if ($O.Class -eq 'computer' -and $lost) { $notes += 'Der Computer muss neu in die Domäne aufgenommen werden.' }
    "Zurückgeholt nach $(Get-OuPath $parent), Kennung (SID) wie vorher, $set Angaben und $n Mitgliedschaften ergänzt. $($notes -join ' ')".Trim()
}
function Start-Mount([string]$Folder, [string]$Sha) {
    $dit = Join-Path $Folder 'ntds.dit'
    if ($Sha -and (Get-FileHash -LiteralPath $dit -Algorithm SHA256).Hash -ne $Sha) { throw 'Die Datenbank der Kopie ist beschädigt oder verändert (Prüfsumme stimmt nicht).' }
    $used = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | ForEach-Object { $_.Port })
    $port = @(51389..51789 | Where-Object { $x = $_; -not @($x..($x + 3) | Where-Object { $used -contains $_ }).Count })[0]
    $log = Join-Path $work 'Log'; [void](New-Item -ItemType Directory -Path $log)
    $p = New-Object Diagnostics.Process; $i = $p.StartInfo; $i.FileName = Join-Path $sys 'dsamain.exe'; $i.UseShellExecute = $false; $i.CreateNoWindow = $true; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true
    $i.Arguments = "-dbpath `"$dit`" -logpath `"$log`" -ldapport $port -sslport $($port + 1) -gcport $($port + 2) -gcsslport $($port + 3)"
    [void]$p.Start(); $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync(); $end = (Get-Date).AddMinutes(5); $why = ''
    while ((Get-Date) -lt $end) {
        if ($p.HasExited) { throw "Die Kopie lässt sich nicht öffnen (dsamain $($p.ExitCode)): $(Get-Tail (($o.Result + ' ' + $e.Result) -replace '\s+', ' ').Trim())" }
        try { $c = New-Ldap $port; [void]@(Find-Ldap $c $base '(objectClass=*)' @('objectGUID') 'Base'); return [pscustomobject]@{ Process = $p; Conn = $c } } catch { $why = $_.Exception.Message; Start-Sleep -Seconds 2 }
    }
    Stop-Mount ([pscustomobject]@{ Process = $p; Conn = $null }); throw "Die geöffnete Kopie antwortet nicht: $why"
}
function Stop-Mount($M) { if (-not $M) { return }; try { if ($M.Conn) { $M.Conn.Dispose() } } catch { }; try { if (-not $M.Process.HasExited) { $M.Process.Kill(); [void]$M.Process.WaitForExit(30000) } } catch { } }

function Invoke-Restore([string[]]$Keys, [bool]$Apply) {
    # Vergleichen und Zurückholen laufen über denselben Weg: Es wird nur geändert, was der Vergleich in diesem Moment noch zeigt.
    $done = New-Object Collections.Generic.List[object]; $mount = $null; $live = $null
    $run = { param($it, [scriptblock]$Do) $r = [pscustomobject]@{ Schluessel = $it.Schluessel; Art = $it.Art; Name = $it.Name; Ok = $true; Ergebnis = '' }
        try { if (-not $it.Machbar) { throw 'Geht nicht automatisch, bitte von Hand.' }; $r.Ergebnis = [string](& $Do) } catch { $r.Ok = $false; $r.Ergebnis = $_.Exception.Message }; $done.Add($r) }
    try {
        switch ($Bereich) {
            'Gpo' {
                $c = Open-Part 'GPO'; Import-Module GroupPolicy; $old = @(Read-GpoCopy $c.Path)
                $items = @(Compare-Gpo $old @(Get-GPO -All -Server $fqdn))
                if ($Apply) { foreach ($i in $items | Where-Object { $Keys -contains $_.Schluessel }) { $g = @($old | Where-Object { "G|$($_.Guid)" -eq $i.Schluessel })[0]; & $run $i { Restore-Policy $g ($i.Zustand -eq 'fehlt') $c.Path } } }
            }
            'Dns' {
                if (-not (Get-Service -Name DNS -ErrorAction SilentlyContinue)) { throw "Auf $dc läuft kein DNS-Server." }
                $c = Open-Part 'DNS'; $items = @(); $z = @{}; $names = @(Get-DnsServerZone | ForEach-Object { [string]$_.ZoneName }); $tmp = Join-Path $work 'DnsJetzt'
                [void](Export-Zones $tmp); $now = @{}; foreach ($x in @(Get-ZoneCopies $tmp)) { $now[$x.Zone] = $x.Text }
                foreach ($f in @(Get-ZoneCopies $c.Path)) {
                    $old = @(Read-Zone $f.Zone $f.Text); $z[$f.Zone] = @{ F = $f; O = $old }
                    if ($names -notcontains $f.Zone) { $items += New-Diff "Z|$($f.Zone)" 'DNS-Zone' $f.Zone 'fehlt' "$($old.Count) Einträge in der Kopie" }
                    elseif ($now.ContainsKey($f.Zone)) { $items += @(Compare-Zone $f.Zone $old @(Read-Zone $f.Zone $now[$f.Zone])) }
                }
                if ($Apply) { foreach ($i in $items | Where-Object { $Keys -contains $_.Schluessel }) { $k = $i.Schluessel -split '\|'; $e = $z[$k[1]]
                    if ($k[0] -eq 'Z') { & $run $i { Restore-Zone $e.F.Zone $e.F.File } } else { & $run $i { Restore-Record $e.F.Zone @($e.O | Where-Object { $_.Name -eq $k[2] -and $_.Type -eq $k[3] }) } } } }
            }
            'Skript' {
                $c = Open-Part 'Medium\SYSVOL'
                $src = @(Get-ChildItem -LiteralPath $c.Path -Recurse -Directory -Filter 'scripts' | Where-Object { $_.FullName -notmatch '[\\/]Policies[\\/]' } | Sort-Object { $_.FullName.Length })[0]
                if (-not $src) { throw 'In der Kopie fehlt der Ordner scripts.' }
                $dst = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters').SysVol; $dst = Join-Path (Join-Path $dst $acc.Domain) 'scripts'
                if (-not (Test-Path -LiteralPath $dst)) { throw "Ordner $dst nicht gefunden." }
                $old = Get-ScriptFiles $src.FullName; $lv = Get-ScriptFiles $dst; $items = @(Compare-Scripts $old $lv)
                if ($Apply) { foreach ($i in $items | Where-Object { $Keys -contains $_.Schluessel }) { $n = $i.Schluessel.Substring(2); & $run $i {
                    $to = Join-Path $dst $n; $t = ''
                    if ($lv[$n]) { $b = Join-Path (Get-Before 'Skripte') $n; [void](New-Item -ItemType Directory -Path (Split-Path $b) -Force); Copy-Item -LiteralPath $to -Destination $b; $t = " Bisherige Fassung: $b" }
                    [void](New-Item -ItemType Directory -Path (Split-Path $to) -Force)
                    # Inhalt schreiben statt Datei kopieren: So gelten die Rechte des Zielordners, nicht die der Arbeitskopie
                    [IO.File]::WriteAllBytes($to, [IO.File]::ReadAllBytes($old[$n].FullName)); "Zurückgeholt.$t" } } }
            }
            'Objekt' {
                $c = Open-Part 'Medium\Active Directory'; $mount = Start-Mount $c.Path $c.Info.Sha256; $live = New-Ldap 389
                $old = Read-Objects $mount.Conn $base; $now = Read-Objects $live $base
                if (-not $old.Count -or -not $now.Count) { throw 'Das Verzeichnis ließ sich nicht lesen.' }
                $items = @(Compare-Objects $old $now)
                if ($Apply) {
                    $om = Get-DnMap $old
                    foreach ($i in $items | Where-Object { $Keys -contains $_.Schluessel }) { $k = $i.Schluessel -split '\|'
                        switch ($k[0]) {
                            'O' { & $run $i { Restore-Object $live $old[$k[1]] $old $now $om } }
                            'A' { & $run $i { $l = $now[$k[1]]; Add-Content -LiteralPath (Join-Path (Get-Before 'Objekte') 'vorher.txt') -Encoding UTF8 -Value "$($l.Dn)`t$($k[2])`t$(@($l.V[$k[2]]) -join ' | ')"; Edit-Ldap $live $l.Dn 'Replace' $k[2] @(Get-Wanted $old[$k[1]] $k[2] $om $now); "$($attrNames[$k[2]]) gesetzt." } }
                            'M' { & $run $i { Edit-Ldap $live $now[$k[1]].Dn 'Add' 'member' @($now[$k[2]].Dn); "Mitglied von $($now[$k[1]].Name)." } }
                        }
                    }
                }
            }
            default { throw 'Bereich fehlt: Gpo, Dns, Objekt oder Skript.' }
        }
    } finally { if ($live) { $live.Dispose() }; Stop-Mount $mount }
    if (-not $Apply) { return $items }
    foreach ($k in $Keys) { if (-not @($done | Where-Object { $_.Schluessel -eq $k }).Count) { $done.Add([pscustomobject]@{ Schluessel = $k; Art = ''; Name = $k; Ok = $false; Ergebnis = 'Kein Unterschied mehr zur Kopie, nichts geändert.' }) } }
    $done
}
#endregion

if ($Aktion -eq 'Lauf') {
    # Arbeitskopie einer abgerissenen Wiederherstellung nicht liegen lassen
    $w = Get-Item -LiteralPath (Join-Path $data 'Wiederherstellung') -ErrorAction SilentlyContinue; if ($w -and $w.CreationTime -lt (Get-Date).AddDays(-1)) { try { Remove-Tree $w.FullName } catch { } }
    try { Start-Run; exit 0 } catch { exit 1 } }

function Get-RunTime { try { ([datetime]@((Get-ScheduledTask -TaskName $task -ErrorAction Stop).Triggers)[0].StartBoundary).ToString('HH:mm') } catch { '05:00' } }

$res = [ordered]@{ Ok = $true; Text = ''; Json = '' }
try {
    switch ($Aktion) {
        'Einrichten' {
            [void](Assert-Dc)
            # Ohne Angabe gilt weiter, was schon eingestellt ist
            $o = Read-Json $cfgFile
            if (-not $Ziel) { $Ziel = if ($o) { [string]$o.Ziel } else { Get-DefaultTarget } }
            if (-not $Tage) { $Tage = if ($o) { [int]$o.Tage } else { 7 } }; if (-not $Anzahl) { $Anzahl = if ($o) { [int]$o.Anzahl } else { 8 } }; if (-not $Uhrzeit) { $Uhrzeit = Get-RunTime }
            $Ziel = $Ziel.Trim(); if ($Ziel.Length -gt 3) { $Ziel = $Ziel.TrimEnd('\') }; Test-Target $Ziel
            if ($Tage -lt 1 -or $Tage -gt 14) { throw 'Abstand: 1 bis 14 Tage.' }
            if ($Anzahl -lt 2 -or $Anzahl -gt 60) { throw 'Anzahl der Kopien: 2 bis 60.' }
            if (-not $Quelltext) { throw 'Quelltext fehlt.' }
            $at = [datetime]::ParseExact($Uhrzeit, 'HH:mm', [Globalization.CultureInfo]::InvariantCulture)
            foreach ($d in $prog, $data) { Protect-Folder $d @($sidSystem, $sidAdmins) }
            [IO.File]::WriteAllText($exe, $Quelltext, (New-Object Text.UTF8Encoding $true))
            Write-Json $cfgFile ([ordered]@{ Ziel = $Ziel; Tage = $Tage; Anzahl = $Anzahl; Seit = [datetime]::UtcNow.ToString('o') })
            $note = ''
            if (-not (Test-Unc $Ziel)) {
                if (-not (Test-Path -LiteralPath $Ziel)) { Protect-Folder $Ziel @($sidSystem, $sidAdmins) }
                $sh = Get-SmbShare -Name $share -ErrorAction SilentlyContinue
                if (-not $sh) { [void](New-SmbShare -Name $share -Path $Ziel -FullAccess ((New-Object Security.Principal.SecurityIdentifier $sidAdmins).Translate([Security.Principal.NTAccount]).Value) -Description 'AD-Kopien (WinDomain Toolkit), nur Administratoren') ; $note = " Freigabe: \\$dc\$share" }
                elseif ([string]$sh.Path -eq $Ziel) { $note = " Freigabe: \\$dc\$share" } else { $note = " Freigabe $share zeigt schon auf $($sh.Path) und bleibt unverändert." }
            }
            $a = New-ScheduledTaskAction -Execute (Join-Path $sys 'WindowsPowerShell\v1.0\powershell.exe') -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$exe`" -Aktion Lauf"
            $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 8) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
            [void](Register-ScheduledTask -TaskName $task -Action $a -Trigger (New-ScheduledTaskTrigger -Daily -At $at) -Settings $set -User 'SYSTEM' -RunLevel Highest -Force -Description "Kopie des Active Directory alle $Tage Tage nach $Ziel (WinDomain Toolkit). Prüft täglich, ob eine fällig ist.")
            $n = Start-Now; $res.Ok = $n.Ok; $res.Text = "Eingerichtet: alle $Tage Tage, die letzten $Anzahl Kopien bleiben.$note $($n.Text)"
        }
        'Jetzt' { if (-not (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)) { throw 'Noch nicht eingerichtet.' }; $n = Start-Now; $res.Ok = $n.Ok; $res.Text = $n.Text }
        'Entfernen' {
            $o = Read-Json $cfgFile
            if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
                if ([string](Get-ScheduledTask -TaskName $task).State -eq 'Running') { throw 'Gerade läuft eine Kopie. Bitte später noch einmal.' }
                Unregister-ScheduledTask -TaskName $task -Confirm:$false
            }
            foreach ($d in $prog, $data) { Remove-Tree $d }
            $res.Text = "Aufgabe und Einstellungen entfernt.$(if ($o) { " Vorhandene Kopien in $($o.Ziel) und die Freigabe bleiben bestehen." })"
        }
        'Stand' {
            $s = Read-Json $standFile; $o = Read-Json $cfgFile
            if ($o) { $res.Json = ConvertTo-Json -Compress -InputObject ([ordered]@{ Ziel = [string]$o.Ziel; Tage = [int]$o.Tage; Anzahl = [int]$o.Anzahl; Uhrzeit = Get-RunTime; Erfolg = $(if ($s -and $s.Erfolg) { (Get-Utc $s.Erfolg).ToString('o') } else { '' }); Ok = [bool](-not $s -or $s.Ok) }) }
            $res.Text = if ($s) { "Ziel $($s.Ziel), alle $($s.Tage) Tage, $($s.Kopien) Kopien. Letzte erfolgreiche: $(if ($s.Erfolg) { (Get-Utc $s.Erfolg).ToLocalTime().ToString('dd.MM.yyyy HH:mm') } else { 'keine' }). $(if ($s.Ok) { $s.Text } else { "Letzter Versuch fehlgeschlagen: $($s.Text)" })" } elseif (Test-Path -LiteralPath $cfgFile) { 'Eingerichtet, noch keine Kopie.' } else { 'Nicht eingerichtet.' }
        }
        { $_ -in 'Kopien', 'Vergleich', 'Zurueck' } {
            $acc = Assert-Dc; $fqdn = "$dc.$($acc.Domain)"; $base = 'DC=' + ($acc.Domain -replace '\.', ',DC='); $som = @{}
            $before = Join-Path $env:ProgramData 'WinDomainToolkit-ADVorher'; $stamp = Get-Date -Format 'yyyy-MM-dd_HHmmss'
            $lock = New-Object Threading.Mutex $false, 'Global\WinDomainToolkit-ADWiederherstellung'; $mine = $false; $work = Join-Path $data 'Wiederherstellung'
            try {
                try { $mine = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $mine = $true }
                if (-not $mine) { throw 'Es läuft schon ein Vergleich oder eine Wiederherstellung. Bitte warten, bis sie fertig ist.' }
                Protect-Folder $data @($sidSystem, $sidAdmins); Remove-Tree $work; Protect-Folder $work @($sidSystem, $sidAdmins)
                if ($Aktion -eq 'Kopien') { $rows = @(Get-CopyList (Get-RestoreTarget) $work | Sort-Object Sort -Descending | Select-Object Kopie, Zeit, Domaene, Gruppenrichtlinien, DnsZonen, MB, Ordner); $res.Text = "$($rows.Count) Kopien" }
                elseif ($Aktion -eq 'Vergleich') {
                    $all = @(Invoke-Restore @() $false | Where-Object { -not $Suche -or "$($_.Art) $($_.Name) $($_.Details)".IndexOf($Suche, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
                    $rows = @($all | Select-Object -First 2000)
                    $res.Text = "$($all.Count) Unterschiede$(if ($all.Count -gt $rows.Count) { ", die ersten $($rows.Count) gezeigt, bitte mit einem Suchwort eingrenzen" })"
                } else {
                    $keys = @($Auswahl -split "`n" | Where-Object { $_ } | Select-Object -Unique); if (-not $keys.Count) { throw 'Nichts ausgewählt.' }
                    $rows = @(Invoke-Restore $keys $true); $bad = @($rows | Where-Object { -not $_.Ok }).Count
                    $res.Ok = -not $bad; $res.Text = "$($rows.Count - $bad) zurückgeholt$(if ($bad) { ", $bad nicht" })$(if (Test-Path -LiteralPath (Join-Path $before $stamp)) { ". Vorheriger Stand: $(Join-Path $before $stamp)" })"
                }
                $res.Json = ConvertTo-Json -Compress -Depth 3 -InputObject $rows
            } finally { if ($mine) { try { Remove-Tree $work } finally { $lock.ReleaseMutex() } }; $lock.Dispose() }
        }
    }
} catch { $res.Ok = $false; $res.Text = $_.Exception.Message }
[pscustomobject]$res
