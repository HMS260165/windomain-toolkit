# WinDomain Toolkit - regelmäßige Kopie des Active Directory (ab v5.10) und Wiederherstellung daraus (ab v5.11). Die Arbeit macht Private\AdSicherung.ps1 auf dem Domänencontroller.

function Invoke-DUAdBackup([string]$Dc, [object[]]$Arguments, [pscredential]$Credential) {
    $sb = [scriptblock]::Create([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AdSicherung.ps1'), [Text.Encoding]::UTF8))
    $p = @{ ComputerName = $Dc; ScriptBlock = $sb; ArgumentList = $Arguments }; if ($Credential) { $p.Credential = $Credential }
    $r = @(Invoke-DUOnTargets @p)[0]; $pc = ($Dc -split '\.')[0].ToUpper()
    $d = if ($r -and $r.Ok) { @($r.Data | Where-Object { $_ -and $_.PSObject.Properties['Text'] })[-1] }
    # Json statt Objekten: Über WinRM kämen verschachtelte Objekte nur als Text an
    if ($d) { [pscustomobject]@{ Computer = $pc; Ok = [bool]$d.Ok; Ergebnis = [string]$d.Text; Json = [string]$d.Json } }
    else { [pscustomobject]@{ Computer = $pc; Ok = $false; Ergebnis = $(if ($r -and $r.Error) { [string]$r.Error } else { 'keine Antwort' }); Json = '' } }
}
function Get-DUPdc { [string][DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().PdcRoleOwner.Name }
function Get-DUAdBackup {
    <#
    .SYNOPSIS  Stand der AD-Kopien auf allen Domänencontrollern (nur lesen).
    .EXAMPLE   Get-DUAdBackup | Format-List
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [pscredential]$Credential)
    if (-not $ComputerName) { $ComputerName = @(Search-DUAd -Base (Get-DUAdContext).Dn -Filter '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))' -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.name } } | Where-Object { $_ } | Sort-Object -Unique) }
    foreach ($c in $ComputerName) {
        $r = Invoke-DUAdBackup $c @('Stand') $Credential; $j = if ($r.Json) { $r.Json | ConvertFrom-Json }
        [pscustomobject]@{ Computer = $r.Computer; Ok = $r.Ok; Ergebnis = $r.Ergebnis; Ziel = $(if ($j) { [string]$j.Ziel }); Tage = $(if ($j) { [int]$j.Tage }); Anzahl = $(if ($j) { [int]$j.Anzahl }); Uhrzeit = $(if ($j) { [string]$j.Uhrzeit }) }
    }
}
function Set-DUAdBackup {
    <#
    .SYNOPSIS  Richtet auf einem Domänencontroller eine regelmäßige Kopie des Active Directory ein, ohne Windows Server-Sicherung.
    .DESCRIPTION  Kopiert mit Bordmitteln (ntdsutil) AD-Datenbank, Registrierung und SYSVOL, dazu alle Gruppenrichtlinien und DNS-Zonen. Eine Aufgabe
               (SYSTEM) prüft täglich, ob eine Kopie fällig ist. Zugriff auf die Kopien haben nur SYSTEM und Administratoren, denn sie enthalten die
               Kennwort-Hashes der Domäne. Ersetzt keine Abbild- oder Systemstatus-Sicherung.
    .PARAMETER ComputerName  Domänencontroller; ohne Angabe der PDC-Emulator.
    .PARAMETER Path  Lokaler Ordner auf dem Domänencontroller (D:\AD-Sicherung) oder Freigabe (\\SERVER01\AD-Sicherung). Ohne Angabe wie bisher, beim ersten Mal ein
               zweites Laufwerk, sonst C:. Lokale Ordner werden als AD-Sicherung$ nur für Administratoren freigegeben.
    .PARAMETER Days  Abstand in Tagen (1 bis 14). Ohne Angabe wie bisher, beim ersten Mal 7.
    .PARAMETER Keep  Anzahl der Kopien, die bleiben (2 bis 60). Ohne Angabe wie bisher, beim ersten Mal 8.
    .PARAMETER At    Uhrzeit der täglichen Prüfung. Ohne Angabe wie bisher, beim ersten Mal 05:00.
    .EXAMPLE   Set-DUAdBackup -WhatIf
    .EXAMPLE   Set-DUAdBackup -Path D:\AD-Sicherung -Days 7 -Keep 8
    .EXAMPLE   Set-DUAdBackup -Now        # sofort eine Kopie
    .EXAMPLE   Set-DUAdBackup -Remove     # Aufgabe entfernen, Kopien bleiben
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([string]$ComputerName, [string]$Path = '', [ValidateRange(1, 14)][int]$Days, [ValidateRange(2, 60)][int]$Keep,
        [ValidatePattern('^([01]\d|2[0-3]):[0-5]\d$')][string]$At, [switch]$Now, [switch]$Remove, [pscredential]$Credential)
    if (-not $ComputerName) { $ComputerName = Get-DUPdc }
    $pc = ($ComputerName -split '\.')[0].ToUpper()
    $what = if ($Remove) { 'Aufgabe der AD-Kopie entfernen, vorhandene Kopien bleiben' } elseif ($Now) { 'Sofort eine AD-Kopie anlegen' }
            else { "AD-Kopie $(if ($Days) { "alle $Days Tage" } else { 'im bisherigen Abstand (sonst 7 Tage)' }) nach $(if ($Path) { $Path } else { 'bisherigem Ziel, beim ersten Mal <Laufwerk>:\AD-Sicherung' }), $(if ($Keep) { "$Keep Kopien" } else { 'bisherige Anzahl Kopien (sonst 8)' }) aufbewahren, erste Kopie sofort" }
    if (-not $PSCmdlet.ShouldProcess($pc, $what)) { return }
    Write-DULog "${pc}: $what …"
    $a = if ($Remove) { @('Entfernen') } elseif ($Now) { @('Jetzt') } else { @('Einrichten', $Path, $Days, $Keep, $At, [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AdSicherung.ps1'), [Text.Encoding]::UTF8)) }
    $r = Invoke-DUAdBackup $ComputerName $a $Credential
    Write-DULog "${pc}: $($r.Ergebnis)" $(if ($r.Ok) { 'OK' } else { 'ERROR' })
    $r | Select-Object Computer, Ok, Ergebnis
}

$script:AdRestoreAreas = [ordered]@{ Gpo = 'Gruppenrichtlinien'; Dns = 'DNS-Einträge und Zonen'; Objekt = 'Benutzer, Gruppen, Computer, OUs'; Skript = 'Anmeldeskripte' }
function Invoke-DUAdRestore([string]$Dc, [object[]]$Arguments, [pscredential]$Credential) {
    $r = Invoke-DUAdBackup $Dc $Arguments $Credential
    if (-not $r.Ok -and -not $r.Json) { throw "$($r.Computer): $($r.Ergebnis)" }
    [pscustomobject]@{ Computer = $r.Computer; Ok = $r.Ok; Ergebnis = $r.Ergebnis; Rows = @(if ($r.Json) { foreach ($x in ($r.Json | ConvertFrom-Json)) { $x } }) }
}
function Get-DUAdBackupCopy {
    <#
    .SYNOPSIS  Vorhandene AD-Kopien auflisten, neueste zuerst (nur lesen).
    .PARAMETER ComputerName  Domänencontroller, auf dem die AD-Kopie eingerichtet ist; ohne Angabe der PDC-Emulator.
    .PARAMETER Path  Ordner mit den Kopien, falls dort keine AD-Kopie (mehr) eingerichtet ist.
    .EXAMPLE   Get-DUAdBackupCopy | Format-Table Kopie, Zeit, Gruppenrichtlinien, DnsZonen
    #>
    [CmdletBinding()] param([string]$ComputerName, [string]$Path = '', [pscredential]$Credential)
    if (-not $ComputerName) { $ComputerName = Get-DUPdc }
    (Invoke-DUAdRestore $ComputerName @('Kopien', $Path) $Credential).Rows
}
function Get-DUAdBackupItem {
    <#
    .SYNOPSIS  Vergleicht eine AD-Kopie mit dem heutigen Stand und zeigt, was sich zurückholen lässt. Ändert nichts.
    .DESCRIPTION  Gpo: gelöschte und geänderte Gruppenrichtlinien. Dns: fehlende Zonen, fehlende und geänderte feste Einträge (dynamische tragen
               die Computer selbst ein). Objekt: gelöschte Benutzer, Gruppen, Computer, OUs und Kontakte, geänderte Angaben, fehlende Mitgliedschaften.
               Skript: Dateien in NETLOGON. Für Objekt wird die Datenbank der Kopie auf dem Domänencontroller kurz geöffnet (dsamain).
    .PARAMETER Copy    Name der Kopie aus Get-DUAdBackupCopy, Spalte Kopie.
    .PARAMETER Area    Gpo, Dns, Objekt oder Skript.
    .PARAMETER Filter  Nur Zeilen mit diesem Text.
    .EXAMPLE   Get-DUAdBackupItem -Copy 'DC01\AD_2026-12-28_050000' -Area Objekt -Filter Meier
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Copy, [Parameter(Mandatory)][ValidateSet('Gpo', 'Dns', 'Objekt', 'Skript')][string]$Area, [string]$Filter = '', [string]$ComputerName, [string]$Path = '', [pscredential]$Credential)
    if (-not $ComputerName) { $ComputerName = Get-DUPdc }
    Write-DULog "$(($ComputerName -split '\.')[0].ToUpper()): vergleiche $Copy mit dem heutigen Stand ($($script:AdRestoreAreas[$Area])) …"
    $r = Invoke-DUAdRestore $ComputerName @('Vergleich', $Path, 0, 0, '', '', $Copy, $Area, $Filter) $Credential
    Write-DULog "$($r.Computer): $($r.Ergebnis)" 'OK'
    $r.Rows
}
function Restore-DUAdBackupItem {
    <#
    .SYNOPSIS  Holt Ausgewähltes aus einer AD-Kopie zurück. Geändert wird nur, was sich beim Ausführen noch von der Kopie unterscheidet.
    .DESCRIPTION  Gelöschte Objekte kommen mit ihrer alten Kennung (SID) zurück, ihre Angaben und Gruppen ergänzt die Kopie. War der AD-Papierkorb beim
               Löschen aus, hat ein Benutzer danach kein Kennwort und bleibt deaktiviert, ein Computer muss neu in die Domäne. Bei Gruppen
               werden nur fehlende Mitglieder ergänzt, nie welche entfernt. Der Stand vor der Änderung liegt auf dem Domänencontroller in
               C:\ProgramData\WinDomainToolkit-ADVorher. Ersetzt keine Wiederherstellung einer Domäne ohne laufenden Domänencontroller.
    .PARAMETER Item  Zeilen aus Get-DUAdBackupItem oder deren Schluessel.
    .EXAMPLE   Get-DUAdBackupItem -Copy $k -Area Gpo | Out-GridView -PassThru | Restore-DUAdBackupItem -Copy $k -Area Gpo
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string]$Copy, [Parameter(Mandatory)][ValidateSet('Gpo', 'Dns', 'Objekt', 'Skript')][string]$Area,
        [Parameter(Mandatory, ValueFromPipeline)][object[]]$Item, [string]$ComputerName, [string]$Path = '', [pscredential]$Credential)
    begin { $keys = @(); $names = @() }
    process { foreach ($i in $Item) { if ($i -is [string]) { $keys += $i; $names += $i } elseif ($i.PSObject.Properties['Schluessel']) { $keys += [string]$i.Schluessel; $names += "$($i.Art) $($i.Name) ($($i.Zustand))" } } }
    end {
        if (-not $keys.Count) { throw 'Nichts ausgewählt.' }
        if (-not $ComputerName) { $ComputerName = Get-DUPdc }
        $pc = ($ComputerName -split '\.')[0].ToUpper()
        if (-not $PSCmdlet.ShouldProcess($pc, "Aus $Copy zurückholen: $($names -join '; ')")) { return }
        Write-DULog "${pc}: hole $($keys.Count) Einträge aus $Copy zurück …"
        $r = Invoke-DUAdRestore $ComputerName @('Zurueck', $Path, 0, 0, '', '', $Copy, $Area, '', ($keys -join "`n")) $Credential
        foreach ($x in $r.Rows) { Write-DULog "$($x.Art) $($x.Name): $($x.Ergebnis)" $(if ($x.Ok) { 'OK' } else { 'ERROR' }) }
        Write-DULog "${pc}: $($r.Ergebnis)" $(if ($r.Ok) { 'OK' } else { 'WARN' })
        $r.Rows
    }
}
function Restore-DUAdBackupInteractive {
    <# .SYNOPSIS  Geführte Wiederherstellung in der Konsole (Ueberwachung\AD-Wiederherstellung.cmd): Kopie und Bereich wählen, Vergleich ansehen, auswählen, bestätigen. #>
    [CmdletBinding()] param([string]$ComputerName)
    $pick = { param([string]$Text, [int]$Max) while ($true) { $v = (Read-Host $Text).Trim(); if (-not $v) { return 0 }; if ($v -match '^\d{1,4}$' -and [int]$v -ge 1 -and [int]$v -le $Max) { return [int]$v }; Write-Host "Bitte eine Zahl von 1 bis $Max." } }
    if (-not $ComputerName) { $ComputerName = Get-DUPdc }
    try { $copies = @(Get-DUAdBackupCopy -ComputerName $ComputerName) } catch { Write-Host $_.Exception.Message -ForegroundColor Yellow; return }
    if (-not $copies.Count) { Write-Host 'Keine Kopien gefunden. Bitte zuerst Ueberwachung\AD-Sicherung.cmd ausführen.'; return }
    Write-Host "`nVorhandene Kopien auf $($ComputerName):"; $n = 0; foreach ($k in $copies) { $n++; Write-Host ("  {0,2} = {1}  ({2}, {3} Gruppenrichtlinien, {4} DNS-Zonen)" -f $n, $k.Zeit, $k.Kopie, $k.Gruppenrichtlinien, $k.DnsZonen) }
    $i = & $pick 'Welche Kopie? (leer = Ende)' $copies.Count; if (-not $i) { return }; $copy = [string]$copies[$i - 1].Kopie
    while ($true) {
        $ar = @($script:AdRestoreAreas.Keys); Write-Host "`nWas vergleichen? Dabei ändert sich nichts."; $n = 0; foreach ($a in $ar) { $n++; Write-Host "  $n = $($script:AdRestoreAreas[$a])" }
        $i = & $pick 'Auswahl (leer = Ende)' $ar.Count; if (-not $i) { return }; $area = $ar[$i - 1]
        $f = (Read-Host 'Suchwort, z. B. ein Name (leer = alles)').Trim()
        try { $rows = @(Get-DUAdBackupItem -Copy $copy -Area $area -Filter $f -ComputerName $ComputerName) } catch { Write-Host $_.Exception.Message -ForegroundColor Yellow; continue }
        if (-not $rows.Count) { Write-Host 'Kein Unterschied zur Kopie.'; continue }
        $n = 0; foreach ($r in $rows) { $n++; Write-Host ("  {0,3} = {1} {2}: {3}{4}`n        {5}" -f $n, $r.Art, $r.Name, $r.Zustand, $(if ($r.Machbar) { '' } else { ' (nur von Hand)' }), $r.Details) }
        $v = (Read-Host 'Was zurückholen? Nummern mit Komma, z. B. 1,3 (leer = nichts)').Trim(); if (-not $v) { continue }
        $sel = @($v -split '[,; ]+' | Where-Object { $_ -match '^\d{1,4}$' -and [int]$_ -ge 1 -and [int]$_ -le $rows.Count } | ForEach-Object { $rows[[int]$_ - 1] })
        if (-not $sel.Count) { Write-Host 'Keine gültige Nummer.'; continue }
        Write-Host "`nVORSCHAU, das wird auf $ComputerName geändert:" -ForegroundColor Cyan; foreach ($r in $sel) { Write-Host "  $($r.Art) $($r.Name) ($($r.Zustand)): $($r.Details)" }
        if ((Read-Host 'Jetzt zurückholen? J/N [N]').Trim() -ne 'J') { Write-Host 'Nichts geändert.'; continue }
        try { foreach ($r in @(Restore-DUAdBackupItem -Copy $copy -Area $area -Item $sel -ComputerName $ComputerName -Confirm:$false)) { Write-Host "  $(if ($r.Ok) { 'ok    ' } else { 'FEHLER' }) $($r.Art) $($r.Name): $($r.Ergebnis)" -ForegroundColor $(if ($r.Ok) { 'Green' } else { 'Red' }) } } catch { Write-Host $_.Exception.Message -ForegroundColor Red }
    }
}
