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
    Aufgerufen von Set-DUAdBackup und Get-DUAdBackup (AdBackup.ps1). Rückgabe ist ein Objekt mit Ok, Text und Stand.
#>
param(
    [ValidateSet('Stand', 'Einrichten', 'Jetzt', 'Entfernen', 'Lauf')][string]$Aktion = 'Stand',
    [string]$Ziel = '', [int]$Tage = 7, [int]$Anzahl = 8, [string]$Uhrzeit = '05:00', [string]$Quelltext = ''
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

if ($Aktion -eq 'Lauf') { try { Start-Run; exit 0 } catch { exit 1 } }

$res = [ordered]@{ Ok = $true; Text = ''; Stand = $null }
try {
    switch ($Aktion) {
        'Einrichten' {
            [void](Assert-Dc)
            if (-not $Ziel) { $o = Read-Json $cfgFile; $Ziel = if ($o) { [string]$o.Ziel } else { Get-DefaultTarget } }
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
            $s = Read-Json $standFile
            $res.Text = if ($s) { "Ziel $($s.Ziel), alle $($s.Tage) Tage, $($s.Kopien) Kopien. Letzte erfolgreiche: $(if ($s.Erfolg) { (Get-Utc $s.Erfolg).ToLocalTime().ToString('dd.MM.yyyy HH:mm') } else { 'keine' }). $(if ($s.Ok) { $s.Text } else { "Letzter Versuch fehlgeschlagen: $($s.Text)" })" } elseif (Test-Path -LiteralPath $cfgFile) { 'Eingerichtet, noch keine Kopie.' } else { 'Nicht eingerichtet.' }
        }
    }
} catch { $res.Ok = $false; $res.Text = $_.Exception.Message }
[pscustomobject]$res
