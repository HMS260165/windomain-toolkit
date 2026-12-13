# =============================================================================
# DomainUpdate - AD-Hygiene: fertige PowerShell-Skripte für Punkte ohne automatische Korrektur (v4.1)
# Jedes Skript: Einstellungen oben anpassen, zeigt vorher an, was es tut, fragt J/N (Standard Nein).
# =============================================================================

$script:DUAdScriptHead = @'
#Requires -RunAsAdministrator
# DomainUpdate - AD-Hygiene: __TITLE__
# Erstellt __DATE__. Bitte vor dem Ausführen lesen und die Einstellungen anpassen.
# Anleitung: __DOC__
$ErrorActionPreference = 'Stop'
function Confirm-Step([string]$Text) { Write-Host "`n$Text" -ForegroundColor Yellow; (Read-Host 'So ausführen? J/N [N]') -match '^[JjYy]' }

'@

$script:DUAdScripts = @{
    # ---------------------------------------------------------------- Schattenkopien
    B3 = @{ Title = 'Schattenkopien (VSS) einrichten'; Body = @'
# Einstellungen
$Computer  = @(__TARGETS__)        # Server ohne Schattenkopien
$Volumes   = @('D:')               # Laufwerke mit Freigaben (nicht C: auf DCs nötig)
$MaxSize   = '10%'                 # Speicher für Schattenkopien je Laufwerk
$Zeiten    = @('07:00', '12:00')   # Microsoft-Standard: werktags 7 und 12 Uhr

$block = {
    param($Volumes, $MaxSize, $Zeiten)
    foreach ($v in $Volumes) {
        if (-not (Test-Path "$v\")) { "$env:COMPUTERNAME $v : Laufwerk fehlt - übersprungen"; continue }
        & vssadmin.exe add shadowstorage /for=$v /on=$v /maxsize=$MaxSize 2>&1 | Out-Null
        & vssadmin.exe resize shadowstorage /for=$v /on=$v /maxsize=$MaxSize 2>&1 | Out-Null
        $name = "DomainUpdate-Schattenkopie-$($v.TrimEnd(':'))"
        $act  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -Command `"Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = '$v\' }`""
        $trg  = @($Zeiten | ForEach-Object { New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday, Tuesday, Wednesday, Thursday, Friday -At $_ })
        Register-ScheduledTask -TaskName $name -TaskPath '\DomainUpdate\' -Action $act -Trigger $trg -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
        Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = "$v\" } | Out-Null
        "$env:COMPUTERNAME $v : Speicher $MaxSize, Aufgabe $name ($($Zeiten -join ', ')), erste Schattenkopie erstellt"
    }
}
if (Confirm-Step "Schattenkopien auf $($Computer -join ', ') für $($Volumes -join ', ') einrichten (max. $MaxSize, werktags $($Zeiten -join ' und '))?") {
    Invoke-Command -ComputerName $Computer -ScriptBlock $block -ArgumentList $Volumes, $MaxSize, $Zeiten
}
'@ }
    # ---------------------------------------------------------------- Sicherung
    B1 = @{ Title = 'Windows Server-Sicherung des DCs (Systemstatus) einrichten'; Body = @'
# Einstellungen
$Computer = @(__DCS__)                     # DC(s), die gesichert werden sollen
$Ziel     = '\\NAS\Sicherung\DC'           # Netzwerkfreigabe (eigener Ordner je DC wird angelegt)
$Uhrzeit  = '21:00'                        # täglich
$Konto    = Get-Credential -Message 'Konto mit Schreibrecht auf die Sicherungsfreigabe'

$block = {
    param($Ziel, $Uhrzeit, $Cred)
    if ((Get-WindowsFeature Windows-Server-Backup).InstallState -ne 'Installed') { Install-WindowsFeature Windows-Server-Backup | Out-Null }
    $pol = New-WBPolicy
    Add-WBSystemState -Policy $pol
    Add-WBBareMetalRecovery -Policy $pol
    $t = New-WBBackupTarget -NetworkPath "$Ziel\$env:COMPUTERNAME" -Credential $Cred
    Add-WBBackupTarget -Policy $pol -Target $t | Out-Null
    Set-WBSchedule -Policy $pol -Schedule ([datetime]$Uhrzeit) | Out-Null
    Set-WBPolicy -Policy $pol -Force
    "$env:COMPUTERNAME : tägliche Sicherung (Systemstatus + Bare Metal) um $Uhrzeit nach $Ziel\$env:COMPUTERNAME eingerichtet"
}
# Hinweis: Eine Netzwerkfreigabe behält bei der Windows Server-Sicherung nur die letzte Sicherung.
# Für mehrere Versionen eine eigene Festplatte als Ziel verwenden (New-WBBackupTarget -Disk) oder Sicherungssoftware.
if (Confirm-Step "Tägliche Sicherung um $Uhrzeit auf $($Computer -join ', ') nach $Ziel einrichten?") {
    Invoke-Command -ComputerName $Computer -ScriptBlock $block -ArgumentList $Ziel, $Uhrzeit, $Konto
}
'@ }
    # ---------------------------------------------------------------- Konten
    K4 = @{ Title = '„Kennwort läuft nie ab“ bei Benutzern entfernen'; Body = @'
# Einstellungen: nur die Konten in der Liste behalten, die geändert werden sollen (Dienstkonten NICHT!)
$Konten = @(__NAMES__)

Import-Module ActiveDirectory
Get-ADUser -Filter * -Properties PasswordNeverExpires, PasswordLastSet | Where-Object { $_.SamAccountName -in $Konten } |
    Format-Table SamAccountName, Name, PasswordNeverExpires, PasswordLastSet -AutoSize
Write-Host 'Achtung: Ist das Kennwort älter als das maximale Kennwortalter der Richtlinie, muss der Benutzer es bei der nächsten Anmeldung ändern.' -ForegroundColor Yellow
if (Confirm-Step "Bei $($Konten.Count) Konten 'Kennwort läuft nie ab' entfernen?") {
    foreach ($k in $Konten) { Set-ADUser -Identity $k -PasswordNeverExpires $false; "geändert: $k" }
}
'@ }
    # ---------------------------------------------------------------- Privilegierte Konten
    P4 = @{ Title = 'SPNs von Admin-Konten anzeigen/entfernen'; Body = @'
# Einstellungen
$Konten = @(__NAMES__)

foreach ($k in $Konten) { Write-Host "`n$k" -ForegroundColor Cyan; & setspn.exe -L $k }
Write-Host "`nEmpfehlung: Den Dienst auf ein gMSA umstellen (Menü Sicherheit > Dienstkonto) und danach den SPN vom Admin-Konto entfernen." -ForegroundColor Yellow
$spn = Read-Host 'SPN zum Entfernen (genau wie oben, leer = nichts ändern)'
$acc = if ($spn) { Read-Host 'von Konto' }
if ($spn -and $acc -and (Confirm-Step "SPN '$spn' von '$acc' entfernen? Der Dienst funktioniert danach nur noch, wenn er auf ein anderes Konto umgestellt ist.")) { & setspn.exe -D $spn $acc }
'@ }
    P5 = @{ Title = 'Verwaiste adminCount-Markierung zurücksetzen'; Body = @'
# Einstellungen: ehemalige Admins (nicht mehr in geschützten Gruppen)
$Konten = @(__NAMES__)

Import-Module ActiveDirectory
foreach ($k in $Konten) {
    $u = Get-ADUser -Identity $k -Properties adminCount, nTSecurityDescriptor
    "{0,-25} adminCount={1}  Vererbung deaktiviert={2}" -f $u.SamAccountName, $u.adminCount, $u.nTSecurityDescriptor.AreAccessRulesProtected
}
if (Confirm-Step "Bei $($Konten.Count) Konten adminCount löschen und die Rechtevererbung wieder aktivieren?") {
    foreach ($k in $Konten) {
        $u = Get-ADUser -Identity $k
        Set-ADUser -Identity $u -Clear adminCount
        $e = [adsi]"LDAP://$($u.DistinguishedName)"
        $e.ObjectSecurity.SetAccessRuleProtection($false, $true); $e.CommitChanges()
        "zurückgesetzt: $k"
    }
}
'@ }
    P8 = @{ Title = 'Uneingeschränkte Delegierung entfernen'; Body = @'
# Einstellungen: Konten/Computer mit uneingeschränkter Delegierung (keine DCs)
$Objekte = @(__NAMES__)

Import-Module ActiveDirectory
Write-Host 'Vorher klären, ob ein Dienst (z. B. alte Webanwendung, IIS mit Kerberos) die Delegierung braucht - dann auf eingeschränkte Delegierung umstellen.' -ForegroundColor Yellow
foreach ($o in $Objekte) { $x = Get-ADObject -Filter "sAMAccountName -eq '$o' -or sAMAccountName -eq '$o`$'" -Properties userAccountControl, servicePrincipalName; "$o  SPNs: $(@($x.servicePrincipalName) -join ', ')" }
if (Confirm-Step "Bei $($Objekte.Count) Objekten die uneingeschränkte Delegierung entfernen?") {
    foreach ($o in $Objekte) {
        $x = Get-ADObject -Filter "sAMAccountName -eq '$o' -or sAMAccountName -eq '$o`$'"
        Set-ADAccountControl -Identity $x.DistinguishedName -TrustedForDelegation $false; "geändert: $o"
    }
}
'@ }
    P10 = @{ Title = '„Prä-Windows 2000 kompatibler Zugriff“ bereinigen'; Body = @'
# Entfernt "Authentifizierte Benutzer", "Jeder" und "Anonym" aus der Gruppe (S-1-5-32-554).
# Vorher prüfen: sehr alte Anwendungen (NT4-Zeiten, manche NAS/Linux-Samba) lesen damit Benutzerattribute.
$dom  = ([adsi]'LDAP://RootDSE').defaultNamingContext
$grp  = [adsi]'LDAP://<SID=S-1-5-32-554>'
$weg  = @('S-1-5-11', 'S-1-1-0', 'S-1-5-7') | ForEach-Object { "CN=$_,CN=ForeignSecurityPrincipals,$dom" }
$drin = @($grp.Properties['member'] | Where-Object { $_ -in $weg })
"Aktuelle Mitglieder:"; $grp.Properties['member']
if ($drin -and (Confirm-Step "Entfernen: $($drin -join '; ')?")) {
    foreach ($m in $drin) { [void]$grp.Properties['member'].Remove($m) }; $grp.CommitChanges(); 'erledigt'
}
'@ }
    P11 = @{ Title = 'Windows LAPS einrichten (Schema, Rechte, GPO)'; Body = @'
# Einstellungen
$ComputerOU = '__OU__'                    # OU mit den Arbeitsplätzen/Servern
$GpoName    = 'DomainUpdate - LAPS'
$AlterTage  = 30                          # Kennwort wechselt alle x Tage
$Laenge     = 16

Import-Module LAPS, GroupPolicy
Write-Host "1) Schema erweitern (einmalig, Schema-Admin nötig)  2) Computer dürfen ihr Kennwort schreiben ($ComputerOU)  3) GPO '$GpoName' mit Sicherung ins AD" -ForegroundColor Cyan
if (Confirm-Step 'Windows LAPS so einrichten?') {
    Update-LapsADSchema -Verbose
    Set-LapsADComputerSelfPermission -Identity $ComputerOU
    $g = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue; if (-not $g) { $g = New-GPO -Name $GpoName }
    $k = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'
    Set-GPRegistryValue -Name $GpoName -Key $k -ValueName 'BackupDirectory'    -Type DWord -Value 2 | Out-Null   # 2 = Active Directory
    Set-GPRegistryValue -Name $GpoName -Key $k -ValueName 'PasswordAgeDays'    -Type DWord -Value $AlterTage | Out-Null
    Set-GPRegistryValue -Name $GpoName -Key $k -ValueName 'PasswordLength'     -Type DWord -Value $Laenge | Out-Null
    Set-GPRegistryValue -Name $GpoName -Key $k -ValueName 'PasswordComplexity' -Type DWord -Value 4 | Out-Null   # Groß/Klein/Ziffern/Sonderzeichen
    New-GPLink -Name $GpoName -Target $ComputerOU -ErrorAction SilentlyContinue | Out-Null
    "fertig. Kennwort eines Rechners anzeigen: Get-LapsADPassword -Identity PC02 -AsPlainText"
}
'@ }
    # ---------------------------------------------------------------- Zeit / DCs
    T3 = @{ Title = 'Zeit neu synchronisieren'; Body = @'
$Computer = @(__TARGETS__)
if (Confirm-Step "Zeit auf $($Computer -join ', ') neu synchronisieren (w32tm /resync)?") {
    Invoke-Command -ComputerName $Computer -ScriptBlock { & w32tm.exe /resync /rediscover; "$env:COMPUTERNAME : $(& w32tm.exe /query /source)" }
}
'@ }
    R2 = @{ Title = 'AD-Replikation prüfen und anstoßen'; Body = @'
& repadmin.exe /replsummary
& repadmin.exe /showrepl * /errorsonly
if (Confirm-Step 'Replikation aller Partitionen zwischen allen DCs jetzt anstoßen (repadmin /syncall /AdeP)?') { & repadmin.exe /syncall /AdeP }
'@ }
    R3 = @{ Title = 'dcdiag ausführlich'; Body = @'
$Datei = Join-Path $env:TEMP "dcdiag_$(Get-Date -Format yyyyMMdd_HHmm).txt"
& dcdiag.exe /e /c /v /f:$Datei | Out-Null
& dcdiag.exe /e /q
"Vollständiger Bericht: $Datei"; notepad.exe $Datei
'@ }
    R8 = @{ Title = 'Standardort für neue Computer umleiten'; Body = @'
# Einstellungen: OU, in der neue Computer landen sollen (dort greifen Ihre GPOs)
$ZielOU = '__OU__'
if (Confirm-Step "Neue Computer künftig in '$ZielOU' statt im Container 'Computers' anlegen (redircmp)?") { & redircmp.exe $ZielOU }
'@ }
}
$script:DUAdScripts.B2 = $script:DUAdScripts.B1

function Get-DUAdHealthScript {
    <#
    .SYNOPSIS  Fertiges PowerShell-Skript zu einem Prüfpunkt ohne automatische Korrektur (z. B. Schattenkopien einrichten).
    .EXAMPLE   Get-DUAdHealthScript -Id B3 | Set-Content C:\Temp\Schattenkopien.ps1
    #>
    [CmdletBinding()] param([string]$Id, [object]$Finding, [string]$ConfigPath, [hashtable]$Config)
    if (-not $Finding) { $cfg = Get-DUConfigOrDefault $Config $ConfigPath; $Finding = @(Get-DUAdHealth -Cached -Config $cfg | Where-Object Id -eq $Id)[0]; if (-not $Finding) { throw "Prüfpunkt '$Id' nicht in der letzten AD-Prüfung." } }
    $t = $script:DUAdScripts[[string]$Finding.Id]; if (-not $t) { return $null }
    $q = { param($a) (@($a | Where-Object { $_ } | ForEach-Object { "'" + ([string]$_ -replace "'", "''") + "'" }) -join ', ') }
    $names = @(@($Finding.Objekte) | ForEach-Object { (([string]$_ -split '[ :(]')[0]).Trim() } | Where-Object { $_ })
    $tg = @(@($Finding.Ziele) | Where-Object { $_ -and $_ -notmatch '=' })
    if ($Finding.Id -eq 'B3') { $tg = @(@($Finding.Objekte) | Where-Object { $_ -match ': 0 Schattenkopien' } | ForEach-Object { ([string]$_ -split ':')[0] }) }
    if (-not $tg) { $tg = @(@($Finding.Objekte) | ForEach-Object { (([string]$_ -split '[ :(]')[0]).Trim() } | Where-Object { $_ }) }
    if (-not $tg -and $Finding.Id -in 'B1', 'B2') { $tg = @(try { [DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().DomainControllers | ForEach-Object Name } catch { 'DC01' }) }
    $cfg2 = try { Get-DUConfigOrDefault $Config $ConfigPath } catch { $null }
    $ou = if ($cfg2 -and $cfg2.Targets.SearchBase) { [string]$cfg2.Targets.SearchBase } else { '' }
    if (-not $ou) { try { $ou = "CN=Computers,$((Get-DUAdContext).Dn)" } catch { } }
    $body = ([string]$t.Body).Replace('__TARGETS__', (& $q $tg)).Replace('__NAMES__', (& $q $names)).Replace('__DCS__', (& $q $tg)).Replace('__OU__', $(if ($ou) { $ou } else { 'OU=Computer,DC=firma,DC=local' }))
    ([string]$script:DUAdScriptHead).Replace('__TITLE__', $t.Title).Replace('__DATE__', (Get-Date -Format 'dd.MM.yyyy HH:mm')).Replace('__DOC__', $(if ($Finding.Doku) { [string]$Finding.Doku } else { '-' })) + $body
}
