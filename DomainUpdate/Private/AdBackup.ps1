# WinDomain Toolkit - regelmäßige Kopie des Active Directory (ab v5.10). Die Arbeit macht Private\AdSicherung.ps1 auf dem Domänencontroller.

function Invoke-DUAdBackup([string]$Dc, [object[]]$Arguments, [pscredential]$Credential) {
    $sb = [scriptblock]::Create([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AdSicherung.ps1'), [Text.Encoding]::UTF8))
    $p = @{ ComputerName = $Dc; ScriptBlock = $sb; ArgumentList = $Arguments }; if ($Credential) { $p.Credential = $Credential }
    $r = @(Invoke-DUOnTargets @p)[0]; $pc = ($Dc -split '\.')[0].ToUpper()
    $d = if ($r -and $r.Ok) { @($r.Data | Where-Object { $_ -and $_.PSObject.Properties['Text'] })[-1] }
    if ($d) { [pscustomobject]@{ Computer = $pc; Ok = [bool]$d.Ok; Ergebnis = [string]$d.Text } }
    else { [pscustomobject]@{ Computer = $pc; Ok = $false; Ergebnis = $(if ($r -and $r.Error) { [string]$r.Error } else { 'keine Antwort' }) } }
}
function Get-DUAdBackup {
    <#
    .SYNOPSIS  Stand der AD-Kopien auf allen Domänencontrollern (nur lesen).
    .EXAMPLE   Get-DUAdBackup | Format-List
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [pscredential]$Credential)
    if (-not $ComputerName) { $ComputerName = @(Search-DUAd -Base (Get-DUAdContext).Dn -Filter '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))' -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { [string]$_.dNSHostName } else { [string]$_.name } } | Where-Object { $_ } | Sort-Object -Unique) }
    foreach ($c in $ComputerName) { Invoke-DUAdBackup $c @('Stand') $Credential }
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
    .PARAMETER Days  Abstand in Tagen (1 bis 14).
    .PARAMETER Keep  Anzahl der Kopien, die bleiben (2 bis 60).
    .EXAMPLE   Set-DUAdBackup -WhatIf
    .EXAMPLE   Set-DUAdBackup -Path D:\AD-Sicherung -Days 7 -Keep 8
    .EXAMPLE   Set-DUAdBackup -Now        # sofort eine Kopie
    .EXAMPLE   Set-DUAdBackup -Remove     # Aufgabe entfernen, Kopien bleiben
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([string]$ComputerName, [string]$Path = '', [ValidateRange(1, 14)][int]$Days = 7, [ValidateRange(2, 60)][int]$Keep = 8,
        [ValidatePattern('^([01]\d|2[0-3]):[0-5]\d$')][string]$At = '05:00', [switch]$Now, [switch]$Remove, [pscredential]$Credential)
    if (-not $ComputerName) { $ComputerName = [string][DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain().PdcRoleOwner.Name }
    $pc = ($ComputerName -split '\.')[0].ToUpper()
    $what = if ($Remove) { 'Aufgabe der AD-Kopie entfernen, vorhandene Kopien bleiben' } elseif ($Now) { 'Sofort eine AD-Kopie anlegen' }
            else { "AD-Kopie alle $Days Tage nach $(if ($Path) { $Path } else { 'bisherigem Ziel, beim ersten Mal <Laufwerk>:\AD-Sicherung' }), $Keep Kopien aufbewahren, erste Kopie sofort" }
    if (-not $PSCmdlet.ShouldProcess($pc, $what)) { return }
    Write-DULog "${pc}: $what …"
    $a = if ($Remove) { @('Entfernen') } elseif ($Now) { @('Jetzt') } else { @('Einrichten', $Path, $Days, $Keep, $At, [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'AdSicherung.ps1'), [Text.Encoding]::UTF8)) }
    $r = Invoke-DUAdBackup $ComputerName $a $Credential
    Write-DULog "${pc}: $($r.Ergebnis)" $(if ($r.Ok) { 'OK' } else { 'ERROR' })
    $r
}
