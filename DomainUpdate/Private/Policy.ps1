# =============================================================================
# DomainUpdate v3.7 - Gruppenrichtlinien, Kennwortrichtlinien, Laufwerkszuordnungen (GPP) und Vorschläge
# Lesen ohne RSAT (ADSI/SYSVOL), Ändern mit RSAT (GroupPolicy/ActiveDirectory).
# Jede Änderung: -WhatIf/Vorschau, Rückfrage (ConfirmImpact High), vorher Sicherung (Backup-GPO bzw. JSON).
# =============================================================================

$script:DUDefaultDomainPolicy = '{31B2F340-016D-11D2-945F-00C04FB984F9}'
$script:DUDriveCse = '{5794DAFD-BE60-433F-88A2-1A31939AC01F}'
$script:DUDriveTool = '{2EA1A81B-48E5-45E9-8BB7-A6E3AC170006}'

function Get-DUAdContext {
    $dse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
    $dn = [string]$dse.Properties['defaultNamingContext'][0]
    $conf = [string]$dse.Properties['configurationNamingContext'][0]
    $dns = (($dn -split ',' | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_ -replace '^DC=' }) -join '.')
    [pscustomobject]@{ Dn = $dn; Config = $conf; Dns = $dns; Sysvol = "\\$dns\SYSVOL\$dns\Policies"; Netlogon = "\\$dns\NETLOGON"; NetBios = $env:USERDOMAIN }
}
function Assert-DUModule([string]$Name) {
    if (-not (Get-Module -ListAvailable $Name)) { throw "Für Änderungen wird das Modul $Name (RSAT) benötigt: Einrichtung\RSAT-Installieren.cmd bzw. Install-DURsatTools." }
    Import-Module $Name -ErrorAction Stop -Verbose:$false
}
function Get-DUPolicyBackupDir([hashtable]$Config) {
    $d = Join-Path (Join-Path (Get-DUVulnCacheDir $Config) 'GpoBackup') (Get-Date -Format 'yyyyMMdd_HHmmss')
    New-Item -ItemType Directory -Path $d -Force | Out-Null; $d
}
function Get-DUConfigOrDefault([hashtable]$Config, [string]$ConfigPath) { if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig } }

# ------------------------------- GPO lesen -----------------------------------
function ConvertFrom-DUGpLink([string]$GpLink) {
    # "[LDAP://cn={GUID},cn=policies,...;0][...]" -> Guid + Option (0 an, 1 aus, 2 erzwungen, 3 aus+erzwungen)
    foreach ($m in [regex]::Matches([string]$GpLink, '\[LDAP://cn=(\{[0-9A-Fa-f-]+\}),[^;]*;(\d+)\]')) {
        $o = [int]$m.Groups[2].Value
        [pscustomobject]@{ Guid = $m.Groups[1].Value.ToUpper(); Enabled = -not ($o -band 1); Enforced = [bool]($o -band 2) }
    }
}
function Get-DUGpoSettingsKind([string]$Ext) {
    # bewusst einfache Konstrukte (Windows PowerShell 5.1)
    $pairs = @(
        '{827D319E-6EAC-11D2-A4EA-00C04F79F83A}|Sicherheit', '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}|Administrative Vorlagen',
        '{5794DAFD-BE60-433F-88A2-1A31939AC01F}|Laufwerke', '{25537BA6-77A8-11D2-9B6C-0000F8080861}|Ordnerumleitung', '{42B5FAAE-6536-11D2-AE5A-0000F87571E3}|Skripte',
        '{C6DC5466-785A-11D2-84D0-00C04FB169F7}|Softwareverteilung', '{BC75B1ED-5833-4858-9BB8-CBF0B166DF9D}|Drucker (GPP)', '{8A28E2C5-8D06-49A4-A08C-632DAA493E17}|Drucker (bereitgestellt)',
        '{B087BE9D-ED37-454F-AF9C-04291E351182}|Registrierung (GPP)', '{7150F9BF-48AD-4DA4-A49C-29EF4A8369BA}|Dateien (GPP)', '{6A4C88C6-C502-4F74-8F60-2CB23EDC24E2}|Netzwerkfreigaben (GPP)',
        '{17D89FEC-5C44-4972-B12D-241CAEF74509}|Lokale Benutzer/Gruppen (GPP)', '{AADCED64-746C-4633-A97C-D61349046527}|Geplante Aufgaben (GPP)', '{91FBB303-0CD5-4055-BF42-E512A681B325}|Dienste (GPP)',
        '{F312195E-3D9D-447A-A3F5-08DFFA24735E}|Firewall', '{0ACDD40C-75AC-47AB-BAA0-BF6DE7E7FE63}|WLAN', '{D76B9641-3288-4F75-942D-087DE603E3EA}|LAPS', '{F3CCC681-B74C-4060-9F26-CD84525DCA2A}|Überwachung (Audit)')
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($pr in $pairs) {
        $kv = $pr.Split('|')
        if ($Ext.IndexOf($kv[0], [StringComparison]::OrdinalIgnoreCase) -ge 0) { $out.Add($kv[1]) }
    }
    [string]::Join(', ', $out.ToArray())
}
function Get-DUGpoLinkMap([object]$Ctx) {
    # GUID -> Liste der Verknüpfungen (Domäne/OUs/Standorte)
    $links = @{}
    $holders = New-Object System.Collections.Generic.List[object]
    foreach ($h in @(Search-DUAd -Base $Ctx.Dn -Filter '(gPLink=*)' -Props 'distinguishedName', 'gPLink', 'gPOptions')) { $holders.Add($h) }
    try { foreach ($h in @(Search-DUAd -Base "CN=Sites,$($Ctx.Config)" -Filter '(&(objectClass=site)(gPLink=*))' -Props 'distinguishedName', 'gPLink', 'gPOptions')) { $holders.Add($h) } } catch { }
    foreach ($h in $holders) {
        foreach ($l in @(ConvertFrom-DUGpLink ([string]$h.gPLink))) {
            if (-not $links.ContainsKey($l.Guid)) { $links[$l.Guid] = New-Object System.Collections.Generic.List[object] }
            $links[$l.Guid].Add([pscustomobject]@{ Target = [string]$h.distinguishedName; Enabled = [bool]$l.Enabled; Enforced = [bool]$l.Enforced })
        }
    }
    $links
}
function ConvertTo-DUGpoRow([object]$G, [hashtable]$Links) {
    $guid = ([string]$G.name).ToUpper()
    $v = 0L; [void][int64]::TryParse([string]$G.versionNumber, [ref]$v)
    $userVer = [int][math]::Floor($v / 65536); $compVer = [int]($v % 65536)
    $flags = 0; [void][int]::TryParse([string]$G.flags, [ref]$flags)
    $status = 'aktiv'
    if ($flags -eq 1) { $status = 'Benutzer aus' } elseif ($flags -eq 2) { $status = 'Computer aus' } elseif ($flags -eq 3) { $status = 'alles aus' }
    $l = @()
    if ($Links.ContainsKey($guid)) { $l = @($Links[$guid].ToArray()) }
    $parts = New-Object System.Collections.Generic.List[string]
    $targets = New-Object System.Collections.Generic.List[string]
    foreach ($x in $l) {
        $t = Format-DUDn $x.Target
        if (-not $t) { $t = ((@(([string]$x.Target) -split ',' | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_.Substring(3) })) -join '.') + ' (Domäne)' }
        if (-not $x.Enabled) { $t += ' (Verknüpfung aus)' }
        if ($x.Enforced) { $t += ' (erzwungen)' }
        $parts.Add($t); $targets.Add([string]$x.Target)
    }
    $linked = '(nicht verknüpft)'
    if ($parts.Count -gt 0) { $linked = [string]::Join('; ', $parts.ToArray()) }
    $o = New-Object PSObject
    $o | Add-Member NoteProperty Name ([string]$G.displayName)
    $o | Add-Member NoteProperty Guid $guid
    $o | Add-Member NoteProperty Status $status
    $o | Add-Member NoteProperty LinkedTo $linked
    $o | Add-Member NoteProperty Links $parts.Count
    $o | Add-Member NoteProperty LinkTargets $targets.ToArray()
    $o | Add-Member NoteProperty UserVersion $userVer
    $o | Add-Member NoteProperty ComputerVersion $compVer
    $o | Add-Member NoteProperty UserSettings (Get-DUGpoSettingsKind ([string]$G.gPCUserExtensionNames))
    $o | Add-Member NoteProperty ComputerSettings (Get-DUGpoSettingsKind ([string]$G.gPCMachineExtensionNames))
    $o | Add-Member NoteProperty WmiFilter ([string]$G.gPCWQLFilter)
    $o | Add-Member NoteProperty Created $G.whenCreated
    $o | Add-Member NoteProperty Changed $G.whenChanged
    $o | Add-Member NoteProperty Path ([string]$G.gPCFileSysPath)
    $o | Add-Member NoteProperty Dn ([string]$G.distinguishedName)
    $o
}
function Get-DUGpo {
    <#
    .SYNOPSIS  Alle Gruppenrichtlinien mit Status, Verknüpfungen (Domäne/OUs/Standorte), Versionen und Art der Einstellungen. Ohne RSAT.
    .EXAMPLE   Get-DUGpo | Format-Table Name, Status, LinkedTo, Settings
    #>
    [CmdletBinding()] param([string]$Name)
    $ctx = Get-DUAdContext
    $links = Get-DUGpoLinkMap $ctx
    $filter = '(objectClass=groupPolicyContainer)'
    if ($Name) { $filter = "(&(objectClass=groupPolicyContainer)(displayName=$Name))" }
    $props = 'displayName', 'name', 'flags', 'versionNumber', 'whenCreated', 'whenChanged', 'gPCFileSysPath', 'gPCUserExtensionNames', 'gPCMachineExtensionNames', 'gPCWQLFilter', 'distinguishedName'
    $all = @(Search-DUAd -Base "CN=Policies,CN=System,$($ctx.Dn)" -Filter $filter -Props $props | Sort-Object { [string]$_.displayName })
    foreach ($g in $all) {
        try { ConvertTo-DUGpoRow $g $links }
        catch {
            # eine fehlerhafte GPO darf die Liste nicht leeren: Zeile mit Hinweis statt Abbruch
            Write-DULog "GPO '$([string]$g.displayName)' konnte nicht gelesen werden: $($_.Exception.Message) $($_.ScriptStackTrace)" 'WARN'
            [pscustomobject]@{ Name = [string]$g.displayName; Guid = ([string]$g.name).ToUpper(); Status = "Lesefehler: $($_.Exception.Message)"; LinkedTo = ''; Links = 0; LinkTargets = @(); UserVersion = 0; ComputerVersion = 0; UserSettings = ''; ComputerSettings = ''; WmiFilter = ''; Created = $null; Changed = $null; Path = [string]$g.gPCFileSysPath; Dn = [string]$g.distinguishedName }
        }
    }
}
function Show-DUGpoReport {
    <# .SYNOPSIS  HTML-Bericht einer GPO (alle Einstellungen, wie in der GPMC) erzeugen und öffnen. Braucht RSAT Gruppenrichtlinien. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Name, [string]$Path, [switch]$NoOpen, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule GroupPolicy
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $Path) { $d = Join-Path $cfg.Reporting.OutputPath 'GPO'; New-Item -ItemType Directory $d -Force | Out-Null; $Path = Join-Path $d ("GPO_{0}_{1}.html" -f ($Name -replace '[^\w\-]', '_'), (Get-Date -Format 'yyyyMMdd_HHmm')) }
    Get-GPOReport -Name $Name -ReportType Html -Path $Path
    if (-not $NoOpen) { Start-Process $Path }
    Get-Item $Path
}
function Edit-DUGpo {
    <# .SYNOPSIS  Öffnet die GPO im Gruppenrichtlinienverwaltungs-Editor (gpme.msc). Vorher wird eine Sicherung angelegt. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$Name, [switch]$NoBackup, [string]$ConfigPath, [hashtable]$Config)
    $g = @(Get-DUGpo -Name $Name)[0]; if (-not $g) { throw "GPO '$Name' nicht gefunden." }
    if (-not $NoBackup) { try { Backup-DUGpo -Name $Name -Config (Get-DUConfigOrDefault $Config $ConfigPath) -Comment 'vor Bearbeitung' | Out-Null } catch { Write-DULog "Sicherung vor Bearbeitung: $($_.Exception.Message)" 'WARN' } }
    Start-Process gpme.msc -ArgumentList "/gpobject:`"LDAP://$($g.Dn)`""
    Write-DULog "GPO '$Name' im Editor geöffnet." 'OK'
}
function Backup-DUGpo {
    <# .SYNOPSIS  Sichert GPOs (Backup-GPO) nach Cache\GpoBackup\<Zeit>. Wiederherstellen mit Restore-DUGpo. #>
    [CmdletBinding()] param([string[]]$Name, [switch]$All, [string]$Comment = 'DomainUpdate', [string]$Path, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule GroupPolicy
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $Path) { $Path = Get-DUPolicyBackupDir $cfg }
    $res = if ($All -or -not $Name) { Backup-GPO -All -Path $Path -Comment $Comment } else { foreach ($n in $Name) { Backup-GPO -Name $n -Path $Path -Comment $Comment } }
    Write-DULog "GPO-Sicherung: $(@($res).Count) GPO(s) nach $Path" 'OK'
    Get-Item $Path
}
function Get-DUGpoBackup {
    <# .SYNOPSIS  Liste der GPO-Sicherungen (Ordner Cache\GpoBackup). #>
    [CmdletBinding()] param([string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $root = Join-Path (Get-DUVulnCacheDir $cfg) 'GpoBackup'
    foreach ($f in @(Get-ChildItem $root -Recurse -Filter bkupInfo.xml -ErrorAction SilentlyContinue)) {
        try { [xml]$x = Get-Content $f.FullName -Raw
              $b = $x.BackupInst
              [pscustomobject]@{ Name = [string]$b.GPODisplayName.'#cdata-section'; Time = [string]$b.BackupTime.'#cdata-section'; Comment = [string]$b.Comment.'#cdata-section'; BackupId = $f.Directory.Name; Folder = $f.Directory.Parent.FullName } } catch { }
    }
}
function Restore-DUGpo {
    <# .SYNOPSIS  Stellt eine GPO aus einer Sicherung wieder her (Restore-GPO). Vorher wird der aktuelle Stand gesichert. #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Folder, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule GroupPolicy
    if (-not $PSCmdlet.ShouldProcess($Name, "GPO aus $Folder wiederherstellen")) { return }
    Backup-DUGpo -Name $Name -Comment 'vor Wiederherstellung' -Config (Get-DUConfigOrDefault $Config $ConfigPath) | Out-Null
    Restore-GPO -Name $Name -Path $Folder | Out-Null
    Write-DULog "GPO '$Name' aus $Folder wiederhergestellt." 'OK'
}
function New-DUGpo {
    <#
    .SYNOPSIS  Neue GPO anlegen und optional verknüpfen.
    .EXAMPLE   New-DUGpo -Name 'Laufwerke Buchhaltung' -LinkTo 'OU=Benutzer,DC=contoso,DC=local'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Name, [string]$Comment = 'angelegt mit DomainUpdate', [string[]]$LinkTo, [switch]$Enforced, [switch]$LinkDisabled,
          [ValidateSet('AllSettingsEnabled', 'UserSettingsDisabled', 'ComputerSettingsDisabled')][string]$Status = 'AllSettingsEnabled')
    Assert-DUModule GroupPolicy
    if (@(Get-DUGpo -Name $Name)) { throw "GPO '$Name' gibt es bereits." }
    if (-not $PSCmdlet.ShouldProcess($Name, "GPO anlegen$(if ($LinkTo) { " und verknüpfen mit $($LinkTo -join ', ')" })")) { return }
    $g = New-GPO -Name $Name -Comment $Comment
    if ($Status -ne 'AllSettingsEnabled') { $g.GpoStatus = $Status }
    foreach ($t in @($LinkTo | Where-Object { $_ })) { New-GPLink -Guid $g.Id -Target $t -LinkEnabled $(if ($LinkDisabled) { 'No' } else { 'Yes' }) -Enforced $(if ($Enforced) { 'Yes' } else { 'No' }) | Out-Null }
    Write-DULog "GPO '$Name' angelegt$(if ($LinkTo) { ", verknüpft mit $($LinkTo -join ', ')" })." 'OK'
    $g
}
function Set-DUGpoLink {
    <#
    .SYNOPSIS  Verknüpfung einer GPO hinzufügen, entfernen, an/aus schalten oder erzwingen. Vorher Sicherung.
    .EXAMPLE   Set-DUGpoLink -Name 'Laufwerke' -Target 'OU=Benutzer,DC=contoso,DC=local' -Action Add
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)][ValidateSet('Add', 'Remove', 'Enable', 'Disable', 'Enforce', 'Unenforce')][string]$Action,
          [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule GroupPolicy
    $txt = @{ Add = 'verknüpfen mit'; Remove = 'Verknüpfung entfernen von'; Enable = 'Verknüpfung einschalten an'; Disable = 'Verknüpfung ausschalten an'; Enforce = 'erzwingen an'; Unenforce = 'nicht mehr erzwingen an' }[$Action]
    if (-not $PSCmdlet.ShouldProcess($Name, "$txt $Target")) { return }
    if ($Action -ne 'Add') { Backup-DUGpo -Name $Name -Comment "vor Verknüpfung $Action" -Config (Get-DUConfigOrDefault $Config $ConfigPath) | Out-Null }
    switch ($Action) {
        'Add'       { New-GPLink -Name $Name -Target $Target -LinkEnabled Yes | Out-Null }
        'Remove'    { Remove-GPLink -Name $Name -Target $Target | Out-Null }
        'Enable'    { Set-GPLink -Name $Name -Target $Target -LinkEnabled Yes | Out-Null }
        'Disable'   { Set-GPLink -Name $Name -Target $Target -LinkEnabled No | Out-Null }
        'Enforce'   { Set-GPLink -Name $Name -Target $Target -Enforced Yes | Out-Null }
        'Unenforce' { Set-GPLink -Name $Name -Target $Target -Enforced No | Out-Null }
    }
    Write-DULog "GPO '$Name': $txt $Target" 'OK'
}
function Set-DUGpoStatus {
    <# .SYNOPSIS  GPO ganz oder teilweise (Benutzer-/Computerteil) aktivieren bzw. deaktivieren. Vorher Sicherung. #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][ValidateSet('AllSettingsEnabled', 'UserSettingsDisabled', 'ComputerSettingsDisabled', 'AllSettingsDisabled')][string]$Status, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule GroupPolicy
    if (-not $PSCmdlet.ShouldProcess($Name, "Status auf $Status setzen")) { return }
    Backup-DUGpo -Name $Name -Comment "vor Status $Status" -Config (Get-DUConfigOrDefault $Config $ConfigPath) | Out-Null
    (Get-GPO -Name $Name).GpoStatus = $Status
    Write-DULog "GPO '$Name': Status $Status" 'OK'
}
function Copy-DUGpo {
    <# .SYNOPSIS  GPO kopieren (z. B. als Vorlage für eine Abteilung). Die Kopie ist nicht verknüpft. #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$NewName)
    Assert-DUModule GroupPolicy
    if (-not $PSCmdlet.ShouldProcess($Name, "kopieren nach '$NewName'")) { return }
    Copy-GPO -SourceName $Name -TargetName $NewName | Out-Null
    Write-DULog "GPO '$Name' kopiert nach '$NewName' (nicht verknüpft)." 'OK'
}
function Remove-DUGpo {
    <# .SYNOPSIS  GPO löschen - vorher immer Sicherung (Wiederherstellung mit Restore-DUGpo bzw. GPMC "Sicherungen verwalten"). #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')] param([Parameter(Mandatory)][string]$Name, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule GroupPolicy
    if ($Name -in 'Default Domain Policy', 'Default Domain Controllers Policy') { throw "Die '$Name' wird nicht gelöscht." }
    if (-not $PSCmdlet.ShouldProcess($Name, 'GPO LÖSCHEN (mit Sicherung vorher)')) { return }
    $b = Backup-DUGpo -Name $Name -Comment 'vor Löschen' -Config (Get-DUConfigOrDefault $Config $ConfigPath)
    Remove-GPO -Name $Name
    Write-DULog "GPO '$Name' gelöscht. Sicherung: $($b.FullName)" 'OK'
}

# --------------------- GPO-Dateien direkt ändern (Version) --------------------
function Update-DUGpoVersion {
    # Versionsnummer in GPT.ini und AD erhöhen, damit die Clients die Änderung übernehmen. -User: +65536, sonst +1
    param([Parameter(Mandatory)]$Gpo, [switch]$User, [string]$UserExtension, [string]$Tool = $script:DUDriveTool)
    $inc = if ($User) { 65536 } else { 1 }
    $ini = Join-Path $Gpo.Path 'GPT.ini'
    $lines = @(if (Test-Path $ini) { Get-Content $ini } else { '[General]' })
    $old = 0; foreach ($l in $lines) { if ($l -match '^\s*Version\s*=\s*(\d+)') { $old = [int64]$Matches[1] } }
    $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($Gpo.Dn)")
    $adv = [int64]$de.Properties['versionNumber'].Value
    $new = [math]::Max($old, $adv) + $inc
    if (@($lines | Where-Object { $_ -match '^\s*Version\s*=' })) { $lines = @($lines | ForEach-Object { if ($_ -match '^\s*Version\s*=') { "Version=$new" } else { $_ } }) } else { $lines += "Version=$new" }
    Set-Content -Path $ini -Value $lines -Encoding Ascii
    $de.Properties['versionNumber'].Value = [int]$new
    if ($UserExtension) {
        $cur = [string]$de.Properties['gPCUserExtensionNames'].Value
        $de.Properties['gPCUserExtensionNames'].Value = Add-DUGpoExtension $cur $UserExtension $Tool
    }
    $de.CommitChanges(); $de.Dispose()
    $new
}
function Add-DUGpoExtension([string]$Current, [string]$Cse, [string]$Tool) {
    # gPCUserExtensionNames: [{CSE}{Tool}...][...] - CSE + Tool ergänzen, Eintrag {000...} (Snap-in) ergänzen, sortiert
    $h = [ordered]@{}
    foreach ($m in [regex]::Matches($Current, '\[([^\]]+)\]')) {
        $g = @([regex]::Matches($m.Groups[1].Value, '\{[0-9A-Fa-f-]+\}') | ForEach-Object { $_.Value.ToUpper() })
        if ($g) { $h[$g[0]] = New-Object System.Collections.Generic.List[string]; foreach ($x in @($g | Select-Object -Skip 1)) { $h[$g[0]].Add($x) } }
    }
    $zero = '{00000000-0000-0000-0000-000000000000}'
    foreach ($k in @($zero, $Cse.ToUpper())) { if (-not $h.Contains($k)) { $h[$k] = New-Object System.Collections.Generic.List[string] }; if (-not $h[$k].Contains($Tool.ToUpper())) { $h[$k].Add($Tool.ToUpper()) } }
    (@($h.Keys | Sort-Object | ForEach-Object { '[' + $_ + ((@($h[$_] | Sort-Object)) -join '') + ']' })) -join ''
}

# ----------------------------- Kennwortrichtlinien ----------------------------
function ConvertFrom-DUAdInterval($v, [string]$Unit = 'Days') {
    # negative 100-ns-Intervalle -> Tage/Minuten; "nie" = 0 (Alter) bzw. -1 (Sperrdauer bis Admin entsperrt)
    if ($null -eq $v) { return $null }
    $n = [int64]$v
    if ($n -eq [int64]::MinValue) { return $(if ($Unit -eq 'Days') { 0 } else { -1 }) }
    if ($n -eq 0) { return 0 }
    $t = [TimeSpan]::FromTicks([math]::Abs($n))
    if ($Unit -eq 'Days') { [math]::Round($t.TotalDays) } else { [math]::Round($t.TotalMinutes) }
}
function Get-DUPasswordPolicy {
    <#
    .SYNOPSIS  Kennwort- und Kontosperrungsrichtlinie der Domäne und alle Fine-Grained Password Policies (PSOs). Ohne RSAT.
    .EXAMPLE   Get-DUPasswordPolicy | Format-Table
    #>
    [CmdletBinding()] param()
    $ctx = Get-DUAdContext
    $d = @(Search-DUAd -Base $ctx.Dn -Scope Base -Filter '(objectClass=domain)' -Props 'minPwdLength', 'pwdHistoryLength', 'maxPwdAge', 'minPwdAge', 'lockoutThreshold', 'lockoutDuration', 'lockOutObservationWindow', 'pwdProperties')[0]
    $p = [int]$d.pwdProperties
    [pscustomobject]@{ Name = 'Domänenrichtlinie (Default Domain Policy)'; Type = 'Domäne'; Precedence = $null; AppliesTo = 'alle Benutzer ohne PSO'
        MinLength = [int]$d.minPwdLength; History = [int]$d.pwdHistoryLength; Complexity = [bool]($p -band 1); Reversible = [bool]($p -band 16)
        MaxAgeDays = ConvertFrom-DUAdInterval $d.maxPwdAge; MinAgeDays = ConvertFrom-DUAdInterval $d.minPwdAge
        LockoutThreshold = [int]$d.lockoutThreshold; LockoutMinutes = ConvertFrom-DUAdInterval $d.lockoutDuration 'Minutes'; ObservationMinutes = ConvertFrom-DUAdInterval $d.lockOutObservationWindow 'Minutes' }
    foreach ($s in @(try { Search-DUAd -Base "CN=Password Settings Container,CN=System,$($ctx.Dn)" -Filter '(objectClass=msDS-PasswordSettings)' -Props 'name', 'msDS-PasswordSettingsPrecedence', 'msDS-MinimumPasswordLength', 'msDS-PasswordHistoryLength', 'msDS-PasswordComplexityEnabled', 'msDS-PasswordReversibleEncryptionEnabled', 'msDS-MaximumPasswordAge', 'msDS-MinimumPasswordAge', 'msDS-LockoutThreshold', 'msDS-LockoutDuration', 'msDS-LockoutObservationWindow', 'msDS-PSOAppliesTo' } catch { })) {
        [pscustomobject]@{ Name = [string]$s.name; Type = 'PSO'; Precedence = [int]$s.'msDS-PasswordSettingsPrecedence'; AppliesTo = (@($s.'msDS-PSOAppliesTo' | ForEach-Object { Format-DUDn $_ }) -join '; ')
            MinLength = [int]$s.'msDS-MinimumPasswordLength'; History = [int]$s.'msDS-PasswordHistoryLength'; Complexity = [bool]$s.'msDS-PasswordComplexityEnabled'; Reversible = [bool]$s.'msDS-PasswordReversibleEncryptionEnabled'
            MaxAgeDays = ConvertFrom-DUAdInterval $s.'msDS-MaximumPasswordAge'; MinAgeDays = ConvertFrom-DUAdInterval $s.'msDS-MinimumPasswordAge'
            LockoutThreshold = [int]$s.'msDS-LockoutThreshold'; LockoutMinutes = ConvertFrom-DUAdInterval $s.'msDS-LockoutDuration' 'Minutes'; ObservationMinutes = ConvertFrom-DUAdInterval $s.'msDS-LockoutObservationWindow' 'Minutes' }
    }
}
function Get-DUPasswordBaseline([ValidateSet('Microsoft', 'BSI', 'Admins')][string]$Profile = 'Microsoft') {
    switch ($Profile) {
        'Microsoft' { @{ MinLength = 14; History = 24; Complexity = $true; Reversible = $false; MaxAgeDays = 0; MinAgeDays = 1; LockoutThreshold = 10; LockoutMinutes = 10; ObservationMinutes = 10
                         Source = 'Microsoft Security Baseline (Windows 11 / Server 2025): 14 Zeichen, Verlauf 24, kein Ablaufzwang, Sperre nach 10 Fehlversuchen für 10 Minuten' } }
        'BSI'       { @{ MinLength = 12; History = 24; Complexity = $true; Reversible = $false; MaxAgeDays = 0; MinAgeDays = 1; LockoutThreshold = 10; LockoutMinutes = 15; ObservationMinutes = 15
                         Source = 'Orientierung BSI IT-Grundschutz ORP.4 (kein regelmäßiger Wechsel ohne Anlass, ausreichende Länge und Komplexität); konkrete Werte sind eigene Festlegung der Organisation' } }
        'Admins'    { @{ MinLength = 16; History = 24; Complexity = $true; Reversible = $false; MaxAgeDays = 0; MinAgeDays = 1; LockoutThreshold = 5; LockoutMinutes = 30; ObservationMinutes = 30
                         Source = 'Empfehlung für eine PSO der Administratoren (Domänen-Admins, Organisations-Admins, Dienstkonten mit Adminrechten)' } }
    }
}
$script:DUPwdKeys = 'MinLength', 'Complexity', 'History', 'MaxAgeDays', 'MinAgeDays', 'LockoutThreshold', 'LockoutMinutes', 'ObservationMinutes'
function Get-DUPasswordSaved {
    <#
    .SYNOPSIS  Zuletzt gesetzte Kennwortwerte (ab v5.3.0, Config\Sicherheitswerte.json): Profil (Microsoft/BSI/Eigene) und Werte.
               -Area Kennwort = Domäne, LokalKennwort = dieser Computer. $null, wenn noch nichts gesetzt wurde.
    .EXAMPLE   (Get-DUPasswordSaved).Werte
    #>
    [CmdletBinding()] param([ValidateSet('Kennwort', 'LokalKennwort')][string]$Area = 'Kennwort', [string]$ConfigPath, [hashtable]$Config)
    $e = (Read-DUSecurityValueStore (Get-DUSecurityValueFile -Config $Config -ConfigPath $ConfigPath))[$Area]
    if (-not ($e -is [hashtable]) -or -not ($e.Werte -is [hashtable])) { return $null }
    $w = @{}; foreach ($k in $script:DUPwdKeys) { if ($e.Werte.ContainsKey($k) -and $null -ne $e.Werte[$k]) { $w[$k] = $(if ($k -eq 'Complexity') { [bool]$e.Werte[$k] } else { [int]$e.Werte[$k] }) } }
    @{ Profil = [string]$e.Profil; Werte = $w; Am = [string]$e.Am; Von = [string]$e.Von }
}
function Save-DUPasswordSaved {
    # merkt sich Profil und Werte der Kennwortrichtlinie (fehlende Werte bleiben wie zuletzt gespeichert)
    param([ValidateSet('Kennwort', 'LokalKennwort')][string]$Area, [string]$Profil, [hashtable]$Werte, [hashtable]$Config)
    $st = Read-DUSecurityValueStore (Get-DUSecurityValueFile -Config $Config)
    $w = @{}; if ($st[$Area] -is [hashtable] -and $st[$Area].Werte -is [hashtable]) { foreach ($k in $st[$Area].Werte.Keys) { $w[$k] = $st[$Area].Werte[$k] } }
    foreach ($k in $script:DUPwdKeys) { if ($Werte.ContainsKey($k) -and $null -ne $Werte[$k]) { $w[$k] = $(if ($k -eq 'Complexity') { [bool]$Werte[$k] } else { [int]$Werte[$k] }) } }
    $st[$Area] = @{ Profil = $Profil; Werte = $w; Am = (Get-Date).ToString('yyyy-MM-dd HH:mm'); Von = "$env:USERDOMAIN\$env:USERNAME" }
    try { Save-DUSecurityValueStore $st } catch { Write-DULog $_.Exception.Message 'WARN' }
}
function Get-DUPasswordCustomBaseline([hashtable]$Values) {
    # eigene Werte als Prüfmaßstab (fehlende Werte: Microsoft-Baseline) (testbar)
    $b = Get-DUPasswordBaseline Microsoft
    foreach ($k in $script:DUPwdKeys) { if ($Values.ContainsKey($k) -and $null -ne $Values[$k]) { $b[$k] = $Values[$k] } }
    $b.Source = 'Eigene Werte'; $b
}
function Test-DUPasswordValueInput {
    # eigene Werte auf Plausibilität prüfen (testbar); liefert Fehlertexte, leer = in Ordnung
    param([hashtable]$Values)
    $e = @()
    $rng = @{ MinLength = 0, 128; History = 0, 24; MaxAgeDays = 0, 999; MinAgeDays = 0, 998; LockoutThreshold = 0, 999; LockoutMinutes = -1, 99999; ObservationMinutes = 1, 99999 }
    foreach ($k in $rng.Keys) { if ($Values.ContainsKey($k) -and $null -ne $Values[$k]) { $v = [int]$Values[$k]; if ($v -lt $rng[$k][0] -or $v -gt $rng[$k][1]) { $e += "$k muss zwischen $($rng[$k][0]) und $($rng[$k][1]) liegen (ist $v)." } } }
    if ([int]$Values.MaxAgeDays -gt 0 -and [int]$Values.MinAgeDays -ge [int]$Values.MaxAgeDays) { $e += 'Minimales Kennwortalter muss kleiner als das maximale sein.' }
    if ([int]$Values.LockoutThreshold -gt 0 -and $null -ne $Values.ObservationMinutes -and [int]$Values.LockoutMinutes -ge 0 -and [int]$Values.ObservationMinutes -gt [int]$Values.LockoutMinutes) { $e += 'Zähler-Zurücksetzen darf nicht länger sein als die Sperrdauer.' }
    $e
}
function Read-DUPasswordPolicyValues {
    <#
    .SYNOPSIS  Fragt die Kennwort-/Sperrwerte einzeln an der Konsole ab, vorbelegt mit den zuletzt gesetzten eigenen Werten, sonst mit den
               aktuellen Werten der Domäne (Enter = übernehmen). Ergebnis als Hashtable für Test-DUPasswordPolicy -Values und Set-DUPasswordPolicy -Values.
    .EXAMPLE   $v = Read-DUPasswordPolicyValues; Test-DUPasswordPolicy -Values $v | Format-Table
    #>
    [CmdletBinding()] param([hashtable]$Start, [switch]$Local)
    $cur = if ($Local) { Get-DULocalPasswordPolicy } else { @(Get-DUPasswordPolicy | Where-Object Type -eq 'Domäne')[0] }
    if (-not $Start) { $sv = Get-DUPasswordSaved -Area $(if ($Local) { 'LokalKennwort' } else { 'Kennwort' }); if ($sv) { $Start = $sv.Werte } }
    $ms = Get-DUPasswordBaseline Microsoft; $bsi = Get-DUPasswordBaseline BSI
    $q = [ordered]@{
        MinLength = 'Minimale Kennwortlänge (Zeichen; über 14 wird "Grenzwerte lockern" mitgesetzt)'
        Complexity = 'Komplexität erforderlich (J/N)'
        History = 'Kennwortchronik (Anzahl gemerkter Kennwörter, max. 24)'
        MaxAgeDays = 'Maximales Kennwortalter in Tagen (0 = läuft nie ab)'
        MinAgeDays = 'Minimales Kennwortalter in Tagen'
        LockoutThreshold = 'Kontosperrung nach Fehlversuchen (0 = nie sperren)'
        LockoutMinutes = 'Sperrdauer in Minuten (-1 = bis Admin entsperrt)'
        ObservationMinutes = 'Zähler zurücksetzen nach Minuten' }
    while ($true) {
        $v = @{}
        foreach ($e in $q.GetEnumerator()) {
            $k = $e.Key; $c = if ($Start -and $Start.ContainsKey($k) -and $null -ne $Start[$k]) { $Start[$k] } else { $cur.$k }
            $show = { param($x) if ($k -eq 'Complexity') { if ($x) { 'J' } else { 'N' } } else { $x } }
            $a = Read-Host "$($e.Value) [Enter = $(& $show $c); aktuell $(& $show $cur.$k); Microsoft $(& $show $ms[$k]); BSI $(& $show $bsi[$k])]"
            if (-not $a) { $v[$k] = $c; continue }
            if ($k -eq 'Complexity') { $v[$k] = ($a.Trim() -match '^(j|ja|y|yes|1|an)$') }
            elseif ($a.Trim() -match '^-?\d+$') { $v[$k] = [int]$a.Trim() }
            else { Write-Host "  '$a' ist keine Zahl - aktueller Wert bleibt." -ForegroundColor Yellow; $v[$k] = $c }
        }
        $err = @(Test-DUPasswordValueInput $v)
        if (-not $err) { return $v }
        $err | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
        if ((Read-Host 'Werte neu eingeben? J/N [J]') -match '^(n|nein)$') { return $null }
    }
}
function Test-DUPasswordPolicyValues {
    # reine Bewertung (testbar): Policy-Objekt gegen Profil
    param($P, [hashtable]$B)
    $row = { param($s, $ist, $soll, $level, $hint) [pscustomobject]@{ Richtlinie = $P.Name; Einstellung = $s; Ist = $ist; Empfehlung = $soll; Bewertung = $level; Hinweis = $hint } }
    $fmtAge = { param($d) if ([int]$d -eq 0) { 'läuft nie ab' } else { "$d Tage" } }
    & $row 'Minimale Kennwortlänge' $P.MinLength $B.MinLength $(if ($P.MinLength -ge $B.MinLength) { 'OK' } elseif ($P.MinLength -ge 8) { 'Warnung' } else { 'Kritisch' }) $(if ($P.MinLength -lt $B.MinLength) { 'Länge ist der wichtigste Schutz; Passphrasen erlauben' })
    & $row 'Kennwortchronik' $P.History $B.History $(if ($P.History -ge $B.History) { 'OK' } elseif ($P.History -ge 5) { 'Warnung' } else { 'Kritisch' }) ''
    & $row 'Komplexität' $(if ($P.Complexity) { 'an' } else { 'aus' }) 'an' $(if ($P.Complexity -or $P.MinLength -ge 15) { 'OK' } else { 'Kritisch' }) $(if (-not $P.Complexity) { 'ohne Komplexität sind kurze Wörterbuch-Kennwörter möglich' })
    & $row 'Umkehrbare Verschlüsselung' $(if ($P.Reversible) { 'an' } else { 'aus' }) 'aus' $(if ($P.Reversible) { 'Kritisch' } else { 'OK' }) $(if ($P.Reversible) { 'Kennwörter sind praktisch im Klartext gespeichert' })
    & $row 'Maximales Kennwortalter' (& $fmtAge $P.MaxAgeDays) (& $fmtAge $B.MaxAgeDays) $(if ([int]$P.MaxAgeDays -eq 0 -or [int]$P.MaxAgeDays -ge 365) { 'OK' } else { 'Hinweis' }) $(if ([int]$P.MaxAgeDays -gt 0 -and [int]$P.MaxAgeDays -lt 365) { 'regelmäßiger Wechselzwang bringt laut Microsoft und BSI kaum Sicherheit (nur bei Verdacht wechseln); kann bleiben, wenn intern vorgeschrieben' })
    & $row 'Minimales Kennwortalter' "$($P.MinAgeDays) Tage" "$($B.MinAgeDays) Tag" $(if ([int]$P.MinAgeDays -ge 1 -or [int]$P.History -eq 0) { 'OK' } else { 'Warnung' }) $(if ([int]$P.MinAgeDays -lt 1 -and $P.History -gt 0) { 'ohne Mindestalter kann die Chronik durch schnelles Wechseln umgangen werden' })
    & $row 'Kontosperrung nach Fehlversuchen' $(if ($P.LockoutThreshold -eq 0) { 'nie' } else { $P.LockoutThreshold }) $B.LockoutThreshold $(if ($P.LockoutThreshold -eq 0) { 'Kritisch' } elseif ($P.LockoutThreshold -gt 50) { 'Warnung' } elseif ($P.LockoutThreshold -lt 3) { 'Warnung' } else { 'OK' }) $(if ($P.LockoutThreshold -eq 0) { 'kein Schutz gegen Durchprobieren von Kennwörtern' } elseif ($P.LockoutThreshold -lt 3) { 'sehr niedrig: Benutzer sperren sich schnell aus (Störungen, gezieltes Aussperren)' })
    if ($P.LockoutThreshold -gt 0) {
        & $row 'Sperrdauer' $(if ($P.LockoutMinutes -eq -1) { 'bis Admin entsperrt' } else { "$($P.LockoutMinutes) Min." }) "$($B.LockoutMinutes) Min." $(if ($P.LockoutMinutes -eq -1 -or $P.LockoutMinutes -ge $B.LockoutMinutes) { 'OK' } else { 'Warnung' }) ''
        & $row 'Zähler zurücksetzen nach' "$($P.ObservationMinutes) Min." "$($B.ObservationMinutes) Min." $(if ($P.ObservationMinutes -ge [math]::Min($B.ObservationMinutes, 10) -and ($P.LockoutMinutes -eq -1 -or $P.ObservationMinutes -le $P.LockoutMinutes)) { 'OK' } else { 'Warnung' }) ''
    }
}
function Test-DUPasswordPolicy {
    <#
    .SYNOPSIS  Prüft Domänen-Kennwortrichtlinie und PSOs gegen Microsoft-Baseline oder BSI-Orientierung, dazu Konten-Risiken
               (Kennwort läuft nie ab, kein Kennwort nötig, umkehrbar, alte krbtgt-/Administrator-Kennwörter, Admins ohne PSO).
    .EXAMPLE   Test-DUPasswordPolicy -Profile BSI | Format-Table Richtlinie, Einstellung, Ist, Empfehlung, Bewertung -Wrap
    #>
    [CmdletBinding()] param([ValidateSet('Microsoft', 'BSI', 'Eigene')][string]$Profile = 'Microsoft', [hashtable]$Values)
    # -Profile Eigene ohne -Values: die zuletzt gesetzten eigenen Werte (Config\Sicherheitswerte.json)
    if (-not $Values -and $Profile -eq 'Eigene') { $sv = Get-DUPasswordSaved -Area Kennwort; if ($sv -and $sv.Werte.Count) { $Values = $sv.Werte } }
    if ($Values) { $Profile = 'Eigene' } elseif ($Profile -eq 'Eigene') { throw 'Noch keine eigenen Werte gespeichert: bitte -Values angeben (z. B. @{ MinLength = 12; LockoutThreshold = 10 }).' }
    $pol = @(Get-DUPasswordPolicy)
    foreach ($p in $pol) { Test-DUPasswordPolicyValues $p $(if ($p.Type -eq 'PSO' -and $p.Name -match '(?i)admin') { Get-DUPasswordBaseline Admins } elseif ($Values) { Get-DUPasswordCustomBaseline $Values } else { Get-DUPasswordBaseline $Profile }) }
    $ctx = Get-DUAdContext
    $acc = { param($s, $ist, $level, $hint) [pscustomobject]@{ Richtlinie = 'Konten'; Einstellung = $s; Ist = $ist; Empfehlung = ''; Bewertung = $level; Hinweis = $hint } }
    $cnt = { param($f) @(Search-DUAd -Base $ctx.Dn -Filter "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))$f)" -Props 'sAMAccountName') }
    try {
        $ne = & $cnt '(userAccountControl:1.2.840.113556.1.4.803:=65536)'
        & $acc 'Aktive Konten "Kennwort läuft nie ab"' $ne.Count $(if ($ne.Count -gt 0) { 'Hinweis' } else { 'OK' }) "$(@($ne | Select-Object -First 15 | ForEach-Object sAMAccountName) -join ', ') (ok bei langen Kennwörtern/Dienstkonten, sonst prüfen)"
        $nr = & $cnt '(userAccountControl:1.2.840.113556.1.4.803:=32)'
        & $acc 'Aktive Konten "Kennwort nicht erforderlich"' $nr.Count $(if ($nr.Count) { 'Kritisch' } else { 'OK' }) (@($nr | Select-Object -First 15 | ForEach-Object sAMAccountName) -join ', ')
        $rv = & $cnt '(userAccountControl:1.2.840.113556.1.4.803:=128)'
        & $acc 'Konten mit umkehrbarer Verschlüsselung' $rv.Count $(if ($rv.Count) { 'Kritisch' } else { 'OK' }) (@($rv | ForEach-Object sAMAccountName) -join ', ')
        $kd = @(Search-DUAd -Base $ctx.Dn -Filter '(sAMAccountName=krbtgt)' -Props 'pwdLastSet')[0]
        $kt = ConvertFrom-DUFileTime $kd.pwdLastSet
        if ($kt) { $age = ((Get-Date) - $kt).Days; & $acc 'krbtgt-Kennwort zuletzt geändert' "vor $age Tagen ($($kt.ToString('dd.MM.yyyy')))" $(if ($age -gt 365) { 'Warnung' } else { 'OK' }) 'empfohlen: jährlich (zweimal im Abstand von mind. 10 Stunden, Microsoft-Skript New-KrbtgtKeys)' }
        $ad = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=person)(objectClass=user)(objectSid=*-500))' -Props 'sAMAccountName', 'pwdLastSet')
        foreach ($a in $ad) { $t = ConvertFrom-DUFileTime $a.pwdLastSet; if ($t) { $age = ((Get-Date) - $t).Days; & $acc "Kennwort des Kontos $($a.sAMAccountName) (RID 500)" "vor $age Tagen" $(if ($age -gt 365) { 'Warnung' } else { 'OK' }) 'eingebautes Administratorkonto: langes Kennwort, nur für Notfälle' } }
        if (-not @($pol | Where-Object { $_.Type -eq 'PSO' -and $_.AppliesTo -match '(?i)admin' })) { & $acc 'PSO für Administratoren' 'keine' 'Hinweis' 'empfohlen: eigene strengere Richtlinie für Domänen-Admins (New-DUPasswordPso -ForAdmins)' }
    } catch { & $acc 'Kontenprüfung' 'Fehler' 'Hinweis' $_.Exception.Message }
    # weitere GPOs mit Kennwortrichtlinie auf Domänenebene?
    try {
        foreach ($g in @(Get-DUGpo | Where-Object { $_.Guid -ne $script:DUDefaultDomainPolicy -and @($_.LinkTargets) -contains $ctx.Dn })) {
            $inf = Join-Path $g.Path 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
            if ((Test-Path $inf) -and ((Get-Content $inf -Raw) -match 'MinimumPasswordLength|LockoutBadCount')) { & $acc "Kennwortrichtlinie auch in GPO '$($g.Name)'" 'auf Domäne verknüpft' 'Warnung' 'mehrere GPOs mit Kennwortrichtlinie auf Domänenebene: die mit der höchsten Priorität gewinnt - besser nur in der Default Domain Policy pflegen' }
        }
    } catch { }
}
function Set-DUIniValues {
    # GptTmpl.inf (UTF-16) Abschnitt [System Access] setzen; liefert Vorher/Nachher
    param([string]$Path, [string]$Section, [hashtable]$Values, [string]$Text)
    $text = if ($Text) { $Text } elseif ($Path -and (Test-Path $Path)) { [IO.File]::ReadAllText($Path) } else { "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n" }
    $lines = New-Object System.Collections.Generic.List[string]; foreach ($l in ($text -split "`r?`n")) { $lines.Add($l) }
    while ($lines.Count -and $lines[$lines.Count - 1] -eq '') { $lines.RemoveAt($lines.Count - 1) }
    $start = -1; for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim() -ieq "[$Section]") { $start = $i; break } }
    if ($start -lt 0) { $lines.Add("[$Section]"); $start = $lines.Count - 1 }
    $end = $lines.Count; for ($i = $start + 1; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim().StartsWith('[')) { $end = $i; break } }
    $changes = @()
    foreach ($k in $Values.Keys) {
        $found = $false
        for ($i = $start + 1; $i -lt $end; $i++) {
            if ($lines[$i] -match "^\s*$([regex]::Escape($k))\s*=\s*(.*)$") { $old = $Matches[1].Trim(); $lines[$i] = "$k = $($Values[$k])"; $found = $true; if ($old -ne [string]$Values[$k]) { $changes += [pscustomobject]@{ Key = $k; Old = $old; New = $Values[$k] } } }
        }
        if (-not $found) { $lines.Insert($end, "$k = $($Values[$k])"); $end++; $changes += [pscustomobject]@{ Key = $k; Old = '(nicht gesetzt)'; New = $Values[$k] } }
    }
    [pscustomobject]@{ Text = (($lines -join "`r`n") + "`r`n"); Changes = $changes }
}
function Set-DUPasswordPolicy {
    <#
    .SYNOPSIS  Kennwort-/Sperrrichtlinie der Domäne setzen: schreibt in die Default Domain Policy (GptTmpl.inf, Sicherung vorher)
               und setzt die Werte sofort am Domänenobjekt (falls RSAT AD vorhanden). -Profile übernimmt eine Empfehlung.
    .EXAMPLE   Set-DUPasswordPolicy -Profile Microsoft -WhatIf
    .EXAMPLE   Set-DUPasswordPolicy -MinLength 12 -LockoutThreshold 10
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([ValidateSet('Microsoft', 'BSI')][string]$Profile, [hashtable]$Values, [int]$MinLength = -1, [int]$History = -1, [Nullable[bool]]$Complexity, [int]$MaxAgeDays = -2, [int]$MinAgeDays = -1,
          [int]$LockoutThreshold = -1, [int]$LockoutMinutes = -2, [int]$ObservationMinutes = -1, [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $v = @{}
    if ($Profile) { $b = Get-DUPasswordBaseline $Profile; foreach ($k in 'MinLength', 'History', 'Complexity', 'MaxAgeDays', 'MinAgeDays', 'LockoutThreshold', 'LockoutMinutes', 'ObservationMinutes') { $v[$k] = $b[$k] } }
    if ($Values) { $err = @(Test-DUPasswordValueInput $Values); if ($err) { throw ($err -join ' ') }; foreach ($k in $script:DUPwdKeys) { if ($Values.ContainsKey($k) -and $null -ne $Values[$k]) { $v[$k] = $(if ($k -eq 'Complexity') { [bool]$Values[$k] } else { [int]$Values[$k] }) } } }
    if ($MinLength -ge 0) { $v.MinLength = $MinLength }; if ($History -ge 0) { $v.History = $History }; if ($null -ne $Complexity) { $v.Complexity = [bool]$Complexity }
    if ($MaxAgeDays -ge -1) { $v.MaxAgeDays = $MaxAgeDays }; if ($MinAgeDays -ge 0) { $v.MinAgeDays = $MinAgeDays }
    if ($LockoutThreshold -ge 0) { $v.LockoutThreshold = $LockoutThreshold }; if ($LockoutMinutes -ge -1) { $v.LockoutMinutes = $LockoutMinutes }; if ($ObservationMinutes -ge 0) { $v.ObservationMinutes = $ObservationMinutes }
    if (-not $v.Count) { throw 'Keine Werte angegeben (-Profile oder einzelne Werte).' }
    $map = @{ MinLength = 'MinimumPasswordLength'; History = 'PasswordHistorySize'; Complexity = 'PasswordComplexity'; MaxAgeDays = 'MaximumPasswordAge'; MinAgeDays = 'MinimumPasswordAge'
              LockoutThreshold = 'LockoutBadCount'; LockoutMinutes = 'LockoutDuration'; ObservationMinutes = 'ResetLockoutCount' }
    $ini = @{}; foreach ($k in $v.Keys) { $ini[$map[$k]] = $(if ($k -eq 'Complexity') { [int][bool]$v[$k] } elseif ($k -eq 'MaxAgeDays' -and [int]$v[$k] -eq 0) { -1 } else { [int]$v[$k] }) }
    $ini.ClearTextPassword = 0
    $gpo = @(Get-DUGpo | Where-Object Guid -eq $script:DUDefaultDomainPolicy)[0]
    if (-not $gpo) { throw 'Default Domain Policy nicht gefunden.' }
    $inf = Join-Path $gpo.Path 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
    $r = Set-DUIniValues -Path $inf -Section 'System Access' -Values $ini
    if ($v.ContainsKey('MinLength') -and [int]$v.MinLength -gt 14) {
        # über 14 Zeichen nur mit "Grenzwerte für die minimale Kennwortlänge lockern" (Microsoft KB 4557232)
        $r2 = Set-DUIniValues -Text $r.Text -Section 'Registry Values' -Values @{ 'MACHINE\System\CurrentControlSet\Control\SAM\RelaxMinimumPasswordLengthLimits' = '4,1' }
        $r = [pscustomobject]@{ Text = $r2.Text; Changes = @(@($r.Changes) + @($r2.Changes | ForEach-Object { [pscustomobject]@{ Key = 'Grenzwerte für minimale Kennwortlänge lockern'; Old = $_.Old; New = 'aktiviert' } })) }
    }
    $preview = if ($r.Changes) { ($r.Changes | ForEach-Object { "$($_.Key): $($_.Old) -> $($_.New)" }) -join '; ' } else { 'keine Änderung' }
    Write-DULog "Kennwortrichtlinie Vorschau: $preview"
    # Werte merken (Maßstab für die nächste Prüfung, Vorbelegung beim erneuten Setzen)
    $remember = { Save-DUPasswordSaved -Area Kennwort -Profil $(if ($Profile -and -not $Values) { $Profile } else { 'Eigene' }) -Werte $v -Config $cfg }
    if (-not $r.Changes) { if (-not $WhatIfPreference) { & $remember }; return [pscustomobject]@{ Changed = $false; Preview = $preview } }
    if (-not $PSCmdlet.ShouldProcess('Default Domain Policy', "Kennwortrichtlinie ändern: $preview")) { return [pscustomobject]@{ Changed = $false; Preview = $preview } }
    $bk = $null; try { $bk = Backup-DUGpo -Name $gpo.Name -Comment 'vor Kennwortrichtlinie' -Config $cfg } catch { throw "Sicherung der Default Domain Policy fehlgeschlagen - keine Änderung ($($_.Exception.Message))" }
    New-Item -ItemType Directory -Path (Split-Path $inf) -Force | Out-Null
    [IO.File]::WriteAllText($inf, $r.Text, [Text.Encoding]::Unicode)
    & $remember
    $ver = Update-DUGpoVersion -Gpo $gpo
    if (Get-Module -ListAvailable ActiveDirectory) {
        try {
            Import-Module ActiveDirectory -Verbose:$false
            $p = @{ Identity = (Get-DUAdContext).Dns; ErrorAction = 'Stop' }
            if ($v.ContainsKey('MinLength')) { $p.MinPasswordLength = $v.MinLength }; if ($v.ContainsKey('History')) { $p.PasswordHistoryCount = $v.History }
            if ($v.ContainsKey('Complexity')) { $p.ComplexityEnabled = $v.Complexity }; if ($v.ContainsKey('MaxAgeDays')) { $p.MaxPasswordAge = [TimeSpan]::FromDays($v.MaxAgeDays) }
            if ($v.ContainsKey('MinAgeDays')) { $p.MinPasswordAge = [TimeSpan]::FromDays($v.MinAgeDays) }; if ($v.ContainsKey('LockoutThreshold')) { $p.LockoutThreshold = $v.LockoutThreshold }
            if ($v.ContainsKey('LockoutMinutes') -and $v.LockoutMinutes -ge 0) { $p.LockoutDuration = [TimeSpan]::FromMinutes($v.LockoutMinutes) }; if ($v.ContainsKey('ObservationMinutes')) { $p.LockoutObservationWindow = [TimeSpan]::FromMinutes($v.ObservationMinutes) }
            Set-ADDefaultDomainPasswordPolicy @p
        } catch { Write-DULog "Sofort-Übernahme am Domänenobjekt: $($_.Exception.Message) - gilt nach der nächsten Richtlinienaktualisierung des PDC (gpupdate /force auf dem DC)" 'WARN' }
    }
    Write-DULog "Kennwortrichtlinie geändert ($preview), GPO-Version $ver, Sicherung $($bk.FullName)" 'OK'
    [pscustomobject]@{ Changed = $true; Preview = $preview; Backup = $bk.FullName }
}
function New-DUPasswordPso {
    <#
    .SYNOPSIS  Fine-Grained Password Policy (PSO) anlegen und Gruppen/Benutzern zuweisen. -ForAdmins: strenge Werte für Admins.
    .EXAMPLE   New-DUPasswordPso -ForAdmins          # 'PSO-Administratoren' für Domänen-Admins, Organisations-Admins, Schema-Admins
    .EXAMPLE   New-DUPasswordPso -Name 'PSO-Dienstkonten' -Precedence 20 -AppliesTo 'Dienstkonten' -MinLength 24 -LockoutThreshold 0
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([string]$Name, [int]$Precedence = 10, [string[]]$AppliesTo, [switch]$ForAdmins, [int]$MinLength = 16, [int]$History = 24, [bool]$Complexity = $true,
          [int]$MaxAgeDays = 0, [int]$MinAgeDays = 1, [int]$LockoutThreshold = 5, [int]$LockoutMinutes = 30, [int]$ObservationMinutes = 30)
    Assert-DUModule ActiveDirectory
    if ($ForAdmins) {
        if (-not $Name) { $Name = 'PSO-Administratoren' }
        if (-not $AppliesTo) { $sid = (Get-ADDomain).DomainSID.Value; $AppliesTo = @("$sid-512", "$sid-519", "$sid-518" | ForEach-Object { try { (Get-ADGroup -Identity $_).SamAccountName } catch { } }) }
    }
    if (-not $Name) { throw 'Bitte -Name angeben.' }
    $txt = "PSO '$Name' (Rang $Precedence): Länge $MinLength, Chronik $History, Komplexität $Complexity, Ablauf $(if ($MaxAgeDays) { "$MaxAgeDays Tage" } else { 'nie' }), Sperre nach $LockoutThreshold für $LockoutMinutes Min. - für $($AppliesTo -join ', ')"
    if (-not $PSCmdlet.ShouldProcess($Name, $txt)) { return }
    $p = @{ Name = $Name; Precedence = $Precedence; MinPasswordLength = $MinLength; PasswordHistoryCount = $History; ComplexityEnabled = $Complexity; ReversibleEncryptionEnabled = $false
            MaxPasswordAge = [TimeSpan]::FromDays($MaxAgeDays); MinPasswordAge = [TimeSpan]::FromDays($MinAgeDays); LockoutThreshold = $LockoutThreshold
            LockoutDuration = [TimeSpan]::FromMinutes($LockoutMinutes); LockoutObservationWindow = [TimeSpan]::FromMinutes($ObservationMinutes); Description = 'angelegt mit DomainUpdate' }
    New-ADFineGrainedPasswordPolicy @p
    if ($AppliesTo) { Add-ADFineGrainedPasswordPolicySubject -Identity $Name -Subjects $AppliesTo }
    Write-DULog "$txt angelegt." 'OK'
}
function Set-DUPasswordPso {
    <# .SYNOPSIS  PSO ändern (Werte und/oder Zuweisung). Vorher wird der alte Stand als JSON gesichert. #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Name, [int]$Precedence = -1, [int]$MinLength = -1, [int]$History = -1, [int]$LockoutThreshold = -1, [int]$LockoutMinutes = -1, [int]$MaxAgeDays = -1,
          [string[]]$AddSubject, [string[]]$RemoveSubject, [switch]$Remove, [string]$ConfigPath, [hashtable]$Config)
    Assert-DUModule ActiveDirectory
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $old = Get-ADFineGrainedPasswordPolicy -Identity $Name -Properties *
    $p = @{}
    if ($Precedence -ge 0) { $p.Precedence = $Precedence }; if ($MinLength -ge 0) { $p.MinPasswordLength = $MinLength }; if ($History -ge 0) { $p.PasswordHistoryCount = $History }
    if ($LockoutThreshold -ge 0) { $p.LockoutThreshold = $LockoutThreshold }; if ($LockoutMinutes -ge 0) { $p.LockoutDuration = [TimeSpan]::FromMinutes($LockoutMinutes) }; if ($MaxAgeDays -ge 0) { $p.MaxPasswordAge = [TimeSpan]::FromDays($MaxAgeDays) }
    $what = if ($Remove) { 'LÖSCHEN' } else { "ändern: $(($p.Keys | ForEach-Object { "$_=$($p[$_])" }) -join ', ')$(if ($AddSubject) { " +$($AddSubject -join ',')" })$(if ($RemoveSubject) { " -$($RemoveSubject -join ',')" })" }
    if (-not $PSCmdlet.ShouldProcess($Name, "PSO $what")) { return }
    $bf = Join-Path (Get-DUPolicyBackupDir $cfg) "PSO_$($Name -replace '[^\w\-]', '_').json"
    $old | Select-Object Name, Precedence, MinPasswordLength, PasswordHistoryCount, ComplexityEnabled, ReversibleEncryptionEnabled, @{ n = 'MaxPasswordAgeDays'; e = { $_.MaxPasswordAge.TotalDays } }, @{ n = 'MinPasswordAgeDays'; e = { $_.MinPasswordAge.TotalDays } }, LockoutThreshold, @{ n = 'LockoutDurationMin'; e = { $_.LockoutDuration.TotalMinutes } }, @{ n = 'ObservationMin'; e = { $_.LockoutObservationWindow.TotalMinutes } }, AppliesTo | ConvertTo-Json | Set-Content $bf -Encoding UTF8
    if ($Remove) { Set-ADFineGrainedPasswordPolicy -Identity $Name -ProtectedFromAccidentalDeletion $false; Remove-ADFineGrainedPasswordPolicy -Identity $Name -Confirm:$false }
    else {
        if ($p.Count) { Set-ADFineGrainedPasswordPolicy -Identity $Name @p }
        if ($AddSubject) { Add-ADFineGrainedPasswordPolicySubject -Identity $Name -Subjects $AddSubject }
        if ($RemoveSubject) { Remove-ADFineGrainedPasswordPolicySubject -Identity $Name -Subjects $RemoveSubject -Confirm:$false }
    }
    Write-DULog "PSO '$Name' $what (Sicherung $bf)" 'OK'
}

# ----------------------------- Laufwerkszuordnungen ---------------------------
function Format-DUGppFilter($Node) {
    # Zielgruppenadressierung (GPP Item-Level Targeting) lesbar machen, inkl. Sammlungen
    $out = ''
    foreach ($f in @($Node.ChildNodes)) {
        if ($f.NodeType -ne 'Element') { continue }
        $n = if ($f.not -eq '1') { 'NICHT ' } else { '' }
        $t = switch ($f.LocalName) {
            'FilterGroup'      { "${n}Gruppe $($f.name)" }
            'FilterOrgUnit'    { "${n}OU $(Format-DUDn $f.name)" }
            'FilterComputer'   { "${n}Computer $($f.name)" }
            'FilterUser'       { "${n}Benutzer $($f.name)" }
            'FilterWmi'        { if ($f.query -match 'ProductType\s*=\s*1') { "${n}nur Arbeitsplätze" } elseif ($f.query -match 'ProductType\s*<>\s*1') { "${n}nur Server" } else { "${n}WMI $($f.query)" } }
            'FilterTerminal'   { "${n}Terminalsitzung" }
            'FilterCollection' { "$n(" + (Format-DUGppFilter $f) + ')' }
            default            { "$n$($f.LocalName -replace '^Filter')" }
        }
        $out = if ($out) { "$out $(if ($f.bool -eq 'OR') { 'ODER' } else { 'UND' }) $t" } else { $t }
    }
    $out
}
function Get-DUGppTarget($Filters) {
    # Zielgruppe aus GPP-Filtern (testbar): Gruppen (Name+SID), Systeme (WMI ProductType), OU, Anzahl sonstiger Filter
    $g = @(); $sys = 'All'; $ou = ''; $other = 0
    if ($Filters -and $Filters -is [Xml.XmlNode]) {
        foreach ($n in @($Filters.SelectNodes('.//*'))) {
            switch ($n.LocalName) {
                'FilterCollection' { }
                'FilterGroup' { if ($n.GetAttribute('not') -ne '1') { $g += [pscustomobject]@{ Name = $n.GetAttribute('name'); Sid = $n.GetAttribute('sid') } } else { $other++ } }
                'FilterWmi' { $q = $n.GetAttribute('query'); if ($q -match 'ProductType\s*=\s*1\b') { $sys = 'Clients' } elseif ($q -match 'ProductType\s*(<>|!=)\s*1\b') { $sys = 'Servers' } else { $other++ } }
                'FilterOrgUnit' { $ou = $n.GetAttribute('name') }
                default { $other++ }
            }
        }
    }
    [pscustomobject]@{ Groups = $g; GroupNames = @($g | ForEach-Object { $_.Name }); Systems = $sys; OrgUnit = $ou; Other = $other }
}
$script:DUSystemsText = @{ Clients = 'nur Arbeitsplätze'; Servers = 'nur Server'; All = 'alle Systeme' }
function New-DUGppFilterXml {
    # <Filters> für GPP-Einträge: Gruppen (ODER), optional OU, Systeme per WMI ProductType (testbar)
    param([object[]]$Groups, [ValidateSet('Clients', 'Servers', 'All')][string]$Systems = 'Clients', [string]$OrgUnit)
    $esc = { param($s) [Security.SecurityElement]::Escape([string]$s) }
    $f = @(); $first = $true
    foreach ($g in @($Groups | Where-Object { $_ })) { $f += "<FilterGroup bool=`"$(if ($first) { 'AND' } else { 'OR' })`" not=`"0`" name=`"$(& $esc $g.Name)`" sid=`"$(& $esc $g.Sid)`" userContext=`"1`" primaryGroup=`"0`" localGroup=`"0`"/>"; $first = $false }
    if (@($Groups | Where-Object { $_ }).Count -gt 1) { $f = @('<FilterCollection bool="AND" not="0">') + $f + '</FilterCollection>' }
    if ($OrgUnit) { $f += "<FilterOrgUnit bool=`"AND`" not=`"0`" name=`"$(& $esc $OrgUnit)`" userContext=`"1`" directMember=`"0`"/>" }
    if ($Systems -eq 'Clients') { $f += '<FilterWmi bool="AND" not="0" query="SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1" nameSpace="Root\cimv2" property="" variableName=""/>' }
    if ($Systems -eq 'Servers') { $f += '<FilterWmi bool="AND" not="0" query="SELECT * FROM Win32_OperatingSystem WHERE ProductType &lt;&gt; 1" nameSpace="Root\cimv2" property="" variableName=""/>' }
    if ($f) { "<Filters>$($f -join '')</Filters>" } else { '' }
}
function Edit-DUGppXmlEntry {
    # bestehenden GPP-Eintrag (Drive, SharedPrinter …) per uid an Ort und Stelle ändern; alles Übrige bleibt erhalten (testbar)
    param([Parameter(Mandatory)][string]$Xml, [Parameter(Mandatory)][string]$Uid, [hashtable]$Attrs = @{}, [hashtable]$Props = @{}, [string]$Filters, [switch]$SetFilters)
    [xml]$x = $Xml
    $node = @($x.DocumentElement.ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.GetAttribute('uid') -eq $Uid })[0]
    if (-not $node) { throw "Eintrag $Uid nicht gefunden." }
    foreach ($k in $Attrs.Keys) { $node.SetAttribute($k, [string]$Attrs[$k]) }
    $pp = $node.SelectSingleNode('Properties')
    foreach ($k in $Props.Keys) { $pp.SetAttribute($k, [string]$Props[$k]) }
    if ($Props.ContainsKey('action')) { $node.SetAttribute('image', [string](@{ C = 0; R = 1; U = 2; D = 3 }[[string]$Props.action])) }
    $node.SetAttribute('changed', (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
    if ($SetFilters) {
        $old = $node.SelectSingleNode('Filters'); if ($old) { [void]$node.RemoveChild($old) }
        if ($Filters) { [xml]$fx = $Filters; [void]$node.AppendChild($x.ImportNode($fx.DocumentElement, $true)) }
    }
    $sw = New-Object IO.StringWriter; $x.Save($sw); $sw.ToString() -replace 'encoding="utf-16"', 'encoding="utf-8"'
}
function ConvertFrom-DUDrivesXml {
    # Drives.xml (GPP) -> Objekte (testbar)
    param([string]$Xml, [string]$GpoName = '', [string]$GpoGuid = '', [string]$LinkedTo = '')
    if (-not $Xml) { return }
    [xml]$x = $Xml
    foreach ($d in @($x.Drives.Drive)) {
        if (-not $d) { continue }
        $pp = $d.Properties
        $fn = $d.SelectSingleNode('Filters')
        $flt = if ($fn) { Format-DUGppFilter $fn } else { '' }
        $tg = Get-DUGppTarget $fn
        $letter = if ($pp.letter) { "$($pp.letter):" } else { [string]$d.name }
        [pscustomobject]@{
            Letter = $letter; Path = [string]$pp.path; Label = [string]$pp.label
            Action = switch ([string]$pp.action) { 'C' { 'Erstellen' } 'R' { 'Ersetzen' } 'U' { 'Aktualisieren' } 'D' { 'Löschen' } default { [string]$pp.action } }
            ActionCode = [string]$pp.action; Reconnect = ($pp.persistent -eq '1'); Filters = $flt
            Groups = $tg.GroupNames; GroupObjects = $tg.Groups; GroupText = $(if ($tg.GroupNames) { $tg.GroupNames -join ' oder ' } else { 'alle Benutzer' }); Systems = $tg.Systems; SystemsText = $script:DUSystemsText[$tg.Systems]; OrgUnit = $tg.OrgUnit; OtherFilters = $tg.Other
            Disabled = ($d.disabled -eq '1'); Kind = 'GPO-Einstellung'
            Source = "GPO $GpoName"; GpoName = $GpoName; GpoGuid = $GpoGuid; LinkedTo = $LinkedTo; Uid = [string]$d.uid; Changed = [string]$d.changed; ScriptPath = ''
        }
    }
}
function Get-DULogonScriptFile {
    # Anmeldeskripte: NETLOGON (Feld "Anmeldeskript" im Benutzerkonto) und Anmeldeskripte in GPOs (Benutzer > Windows-Einstellungen > Skripts > Anmelden)
    param([object[]]$Gpos)
    $inc = '*.bat', '*.cmd', '*.vbs', '*.ps1', '*.kix'
    $ctx = Get-DUAdContext
    foreach ($s in @(Get-ChildItem $ctx.Netlogon -Recurse -File -Include $inc -ErrorAction SilentlyContinue | Select-Object -First 500)) { [pscustomobject]@{ File = $s; Where = 'NETLOGON'; GpoName = '' } }
    foreach ($g in @($Gpos)) {
        foreach ($part in 'User\Scripts\Logon', 'Machine\Scripts\Startup') {
            $dir = Join-Path $g.Path $part
            if (Test-Path $dir) { foreach ($s in @(Get-ChildItem $dir -Recurse -File -Include $inc -ErrorAction SilentlyContinue)) { [pscustomobject]@{ File = $s; Where = "GPO $($g.Name)"; GpoName = $g.Name } } }
        }
    }
}
function ConvertFrom-DUDriveScript {
    # Laufwerkszuordnungen aus Skripttext (testbar): net use, VBS MapNetworkDrive, New-PSDrive
    param([string]$Text, [string]$Source, [string]$ScriptPath, $Changed)
    $mk = { param($l, $p, $a) [pscustomobject]@{ Letter = $l; Path = $p; Label = ''; Action = $a; ActionCode = ''; Reconnect = $null; Filters = ''; Groups = @(); GroupObjects = @(); GroupText = '(laut Skript)'; Systems = ''; SystemsText = ''; OrgUnit = ''; OtherFilters = 0
            Disabled = $false; Kind = 'Anmeldeskript'; Source = $Source; GpoName = ''; GpoGuid = ''; LinkedTo = ''; Uid = ''; Changed = $Changed; ScriptPath = $ScriptPath } }
    foreach ($m in [regex]::Matches($Text, '(?im)^\s*(?!rem\b|::)[^\r\n]*?net\s+use\s+([A-Z]:)\s+(?:"(\\\\[^"]+)"|(\\\\\S+))')) { & $mk $m.Groups[1].Value.ToUpper() "$($m.Groups[2].Value)$($m.Groups[3].Value)" 'net use' }
    foreach ($m in [regex]::Matches($Text, '(?im)MapNetworkDrive\s*\(?\s*"([A-Z]:)"\s*,\s*"(\\\\[^"]+)"')) { & $mk $m.Groups[1].Value.ToUpper() $m.Groups[2].Value 'VBS' }
    foreach ($m in [regex]::Matches($Text, '(?im)New-PSDrive\b[^\r\n]*-Name\s+["'']?([A-Z])["'']?[^\r\n]*-Root\s+(?:["''](\\\\[^"'']+)["'']|(\\\\\S+))')) { & $mk "$($m.Groups[1].Value.ToUpper()):" "$($m.Groups[2].Value)$($m.Groups[3].Value)" 'PowerShell' }
}
function Get-DUDriveMap {
    <#
    .SYNOPSIS  Alle bestehenden Laufwerkszuordnungen: Gruppenrichtlinien-Einstellungen (Drives.xml in JEDER GPO) und Anmeldeskripte
               (NETLOGON sowie Anmelde-/Startskripte in GPOs). Grundlage für Ändern/Entfernen/Neu.
    .EXAMPLE   Get-DUDriveMap | Format-Table Letter, Path, GroupText, SystemsText, Source
    #>
    [CmdletBinding()] param([switch]$NoScripts)
    $gpos = @(Get-DUGpo)
    foreach ($g in $gpos) {
        $f = Join-Path $g.Path 'User\Preferences\Drives\Drives.xml'
        if (Test-Path $f) { try { ConvertFrom-DUDrivesXml -Xml (Get-Content $f -Raw -Encoding UTF8) -GpoName $g.Name -GpoGuid $g.Guid -LinkedTo $g.LinkedTo } catch { Write-DULog "Drives.xml in '$($g.Name)': $($_.Exception.Message)" 'WARN' } }
    }
    if (-not $NoScripts) {
        foreach ($sf in @(Get-DULogonScriptFile -Gpos $gpos)) {
            $t = try { Get-Content $sf.File.FullName -Raw -ErrorAction Stop } catch { '' }
            if ($t) { ConvertFrom-DUDriveScript -Text $t -Source "Anmeldeskript $($sf.File.Name) ($($sf.Where))" -ScriptPath $sf.File.FullName -Changed $sf.File.LastWriteTime | ForEach-Object { $_.GpoName = $sf.GpoName; $_ } }
        }
    }
}
function New-DUDriveXmlEntry {
    # einzelner <Drive>-Eintrag (testbar)
    param([string]$Letter, [string]$Path, [string]$Label, [ValidateSet('C', 'R', 'U', 'D')][string]$Action = 'U', [bool]$Reconnect = $true,
          [object[]]$Groups, [ValidateSet('Clients', 'Servers', 'All')][string]$Systems = 'Clients', [string]$OrgUnit, [string]$Uid)
    $L = ($Letter.TrimEnd(':')).ToUpper()
    $img = @{ C = 0; R = 1; U = 2; D = 3 }[$Action]
    $esc = { param($s) [Security.SecurityElement]::Escape([string]$s) }
    if (-not $Uid) { $Uid = "{$(([guid]::NewGuid()).ToString().ToUpper())}" }
    $flt = New-DUGppFilterXml -Groups $Groups -Systems $Systems -OrgUnit $OrgUnit
    "<Drive clsid=`"{935D1B74-9CB8-4e3c-9914-7DD559B7A417}`" name=`"${L}:`" status=`"${L}:`" image=`"$img`" changed=`"$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')`" uid=`"$Uid`" bypassErrors=`"1`"><Properties action=`"$Action`" thisDrive=`"NOCHANGE`" allDrives=`"NOCHANGE`" userName=`"`" path=`"$(& $esc $Path)`" label=`"$(& $esc $Label)`" persistent=`"$([int]$Reconnect)`" useLetter=`"1`" letter=`"$L`"/>$flt</Drive>"
}
function Set-DUDrivesXml {
    # Eintrag hinzufügen/ersetzen (gleicher Buchstabe + gleiche Filter) bzw. per Uid/Buchstabe entfernen; liefert neues XML (testbar)
    param([string]$Xml, [string]$Entry, [string]$RemoveUid, [string]$RemoveLetter)
    if (-not $Xml) { $Xml = '<?xml version="1.0" encoding="utf-8"?><Drives clsid="{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}"></Drives>' }
    [xml]$x = $Xml
    $root = $x.DocumentElement
    if ($Entry) {
        [xml]$e = $Entry
        $newF = if ($e.Drive.Filters) { $e.Drive.Filters.OuterXml } else { '' }
        foreach ($d in @($root.SelectNodes('Drive'))) {
            $oldF = if ($d.Filters) { $d.Filters.OuterXml } else { '' }
            if ($d.Properties.letter -eq $e.Drive.Properties.letter -and $oldF -eq $newF) { [void]$root.RemoveChild($d) }
        }
        [void]$root.AppendChild($x.ImportNode($e.DocumentElement, $true))
    }
    foreach ($d in @($root.SelectNodes('Drive'))) {
        if (($RemoveUid -and $d.uid -eq $RemoveUid) -or ($RemoveLetter -and $d.Properties.letter -eq $RemoveLetter.TrimEnd(':').ToUpper())) { [void]$root.RemoveChild($d) }
    }
    $sw = New-Object IO.StringWriter; $xs = New-Object Xml.XmlWriterSettings; $xs.Indent = $false; $xs.Encoding = [Text.Encoding]::UTF8
    $x.Save($sw); $sw.ToString() -replace 'encoding="utf-16"', 'encoding="utf-8"'
}
function Resolve-DUGroup([string]$Name) {
    $n = if ($Name -match '\\') { $Name } else { "$env:USERDOMAIN\$Name" }
    $sid = ([Security.Principal.NTAccount]$n).Translate([Security.Principal.SecurityIdentifier]).Value
    [pscustomobject]@{ Name = $n; Sid = $sid }
}
function New-DUDriveMap {
    <#
    .SYNOPSIS  Laufwerkszuordnung per Gruppenrichtlinien-Einstellung anlegen (GPO wird bei Bedarf angelegt und verknüpft).
               Zielgruppe per Sicherheitsgruppe (mehrere = ODER), Standard nur auf Arbeitsplätzen (keine Server).
    .EXAMPLE   New-DUDriveMap -Letter G -Path '\\SERVER01\Daten' -Label 'Daten' -Group 'Domänen-Benutzer'
    .EXAMPLE   New-DUDriveMap -Letter H -Path '\\SERVER01\Home$\%USERNAME%' -Label 'Persönlich' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Letter, [Parameter(Mandatory)][string]$Path, [string]$Label, [string[]]$Group, [string]$OrgUnit,
          [ValidateSet('Clients', 'Servers', 'All')][string]$Systems = 'Clients', [ValidateSet('C', 'R', 'U', 'D')][string]$Action = 'U', [bool]$Reconnect = $true,
          [string]$GpoName = 'DomainUpdate - Laufwerke', [string]$LinkTo, [string]$ConfigPath, [hashtable]$Config)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if ($Letter.TrimEnd(':') -notmatch '^[A-Za-z]$') { throw "Ungültiger Laufwerksbuchstabe: $Letter" }
    $grp = @(foreach ($g in @($Group | Where-Object { $_ })) { Resolve-DUGroup $g })
    $entry = New-DUDriveXmlEntry -Letter $Letter -Path $Path -Label $Label -Action $Action -Reconnect $Reconnect -Groups $grp -Systems $Systems -OrgUnit $OrgUnit
    $gpo = @(Get-DUGpo -Name $GpoName)[0]
    $ctx = Get-DUAdContext
    if (-not $LinkTo) { $LinkTo = $ctx.Dn }
    $desc = "$($Letter.TrimEnd(':').ToUpper()): -> $Path$(if ($Label) { " ($Label)" }) für $(if ($grp) { ($grp.Name -join ' oder ') } else { 'alle Benutzer' }), $(@{ Clients = 'nur Arbeitsplätze'; Servers = 'nur Server'; All = 'alle Systeme' }[$Systems]) in GPO '$GpoName'$(if (-not $gpo) { " (neu, verknüpft mit $LinkTo)" })"
    if (-not $PSCmdlet.ShouldProcess($GpoName, "Laufwerk zuordnen: $desc")) { return }
    if (-not $gpo) {
        Assert-DUModule GroupPolicy
        $null = New-DUGpo -Name $GpoName -LinkTo $LinkTo -Status ComputerSettingsDisabled -Comment 'Laufwerkszuordnungen (DomainUpdate)' -Confirm:$false
        Start-Sleep -Seconds 3
        $gpo = @(Get-DUGpo -Name $GpoName)[0]
        if (-not $gpo) { throw "GPO '$GpoName' wurde angelegt, ist aber noch nicht lesbar - bitte erneut versuchen." }
    }
    else { try { Backup-DUGpo -Name $GpoName -Comment "vor Laufwerk $Letter" -Config $cfg | Out-Null } catch { throw "Sicherung fehlgeschlagen - keine Änderung ($($_.Exception.Message))" } }
    $f = Join-Path $gpo.Path 'User\Preferences\Drives\Drives.xml'
    New-Item -ItemType Directory -Path (Split-Path $f) -Force | Out-Null
    $old = if (Test-Path $f) { Get-Content $f -Raw -Encoding UTF8 } else { '' }
    [IO.File]::WriteAllText($f, (Set-DUDrivesXml -Xml $old -Entry $entry), (New-Object Text.UTF8Encoding($false)))
    $ver = Update-DUGpoVersion -Gpo $gpo -User -UserExtension $script:DUDriveCse
    Write-DULog "Laufwerk angelegt: $desc (GPO-Version $ver). Gilt bei der nächsten Anmeldung bzw. gpupdate." 'OK'
}
function Get-DUMapGpoSuggestion {
    # GPO für neue Zuordnungen: die GPO, die bereits die meisten Zuordnungen dieser Art enthält, sonst der Standardname
    param([object[]]$Maps, [string]$Default)
    $g = @($Maps | Where-Object { $_.Kind -eq 'GPO-Einstellung' -and $_.GpoName -and ($_.PSObject.Properties['Part'] -eq $null -or $_.Part -eq 'Benutzer') } | Group-Object GpoName | Sort-Object Count -Descending)
    if ($g) { $g[0].Name } else { $Default }
}
function Set-DUDriveMap {
    <#
    .SYNOPSIS  Bestehende Laufwerkszuordnung (Gruppenrichtlinien-Einstellung) ändern - in DERSELBEN GPO, derselbe Eintrag (Uid).
               Nicht angegebene Werte bleiben unverändert, ebenso alle übrigen Einstellungen des Eintrags. Vorher Sicherung der GPO.
    .EXAMPLE   Get-DUDriveMap | Format-Table Letter, Path, GpoName, Uid
    .EXAMPLE   Set-DUDriveMap -GpoName 'DomainUpdate - Laufwerke' -Uid '{…}' -Path '\\SERVER01\Daten2' -Group 'GG-Daten' -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$GpoName, [Parameter(Mandatory)][string]$Uid, [string]$Letter, [string]$Path, [string]$Label, [string[]]$Group,
          [ValidateSet('Clients', 'Servers', 'All')][string]$Systems, [ValidateSet('C', 'R', 'U', 'D')][string]$Action, [Nullable[bool]]$Reconnect, [string]$ConfigPath, [hashtable]$Config)
    $gpo = @(Get-DUGpo -Name $GpoName)[0]; if (-not $gpo) { throw "GPO '$GpoName' nicht gefunden." }
    $f = Join-Path $gpo.Path 'User\Preferences\Drives\Drives.xml'; if (-not (Test-Path $f)) { throw "In '$GpoName' gibt es keine Laufwerkszuordnungen." }
    $old = Get-Content $f -Raw -Encoding UTF8
    $cur = @(ConvertFrom-DUDrivesXml -Xml $old -GpoName $GpoName | Where-Object Uid -eq $Uid)[0]; if (-not $cur) { throw "Zuordnung $Uid in '$GpoName' nicht gefunden." }
    $plan = Get-DUDriveMapChange -Current $cur -Bound $PSBoundParameters -Letter $Letter -Path $Path -Label $Label -Group $Group -Systems $Systems -Action $Action -Reconnect $Reconnect
    if (-not $plan.Changes) { Write-DULog "Laufwerk $($cur.Letter): keine Änderung."; return }
    $desc = "Laufwerk $($cur.Letter) in GPO '$GpoName': $($plan.Changes -join '; ')"
    if (-not $PSCmdlet.ShouldProcess($GpoName, "Laufwerkszuordnung ändern: $desc")) { return }
    $new = Edit-DUGppXmlEntry -Xml $old -Uid $Uid -Attrs $plan.Attrs -Props $plan.Props -Filters $plan.Filters -SetFilters:$plan.SetFilters
    try { Backup-DUGpo -Name $GpoName -Comment "vor Ändern Laufwerk $($cur.Letter)" -Config (Get-DUConfigOrDefault $Config $ConfigPath) | Out-Null } catch { throw "Sicherung fehlgeschlagen - keine Änderung ($($_.Exception.Message))" }
    [IO.File]::WriteAllText($f, $new, (New-Object Text.UTF8Encoding($false)))
    $ver = Update-DUGpoVersion -Gpo $gpo -User -UserExtension $script:DUDriveCse
    Write-DULog "Laufwerkszuordnung geändert: $desc (GPO-Version $ver). Gilt bei der nächsten Anmeldung bzw. gpupdate." 'OK'
}
function Get-DUGppTargetChange {
    # Änderung von Gruppe(n)/Systemen eines GPP-Eintrags (testbar). Liefert Changes, SetFilters, Filters.
    param($Current, [hashtable]$Bound, [string[]]$Group, [string]$Systems, [scriptblock]$Resolver = { param($n) Resolve-DUGroup $n })
    $ch = @()
    $norm = { param($a) (@($a | Where-Object { $_ } | ForEach-Object { ([string]$_ -split '\\')[-1].ToLower() } | Sort-Object) -join '|') }
    $gChanged = $Bound.ContainsKey('Group') -and ((& $norm $Group) -ne (& $norm $Current.Groups))
    $sChanged = $Bound.ContainsKey('Systems') -and $Systems -and $Systems -ne $Current.Systems
    if (-not ($gChanged -or $sChanged)) { return [pscustomobject]@{ Changes = @(); SetFilters = $false; Filters = '' } }
    if ($Current.OtherFilters -gt 0) { throw 'Dieser Eintrag hat weitere Zielgruppenfilter (z. B. Benutzer, Computer, IP-Bereich). Gruppe/Systeme bitte im GPO-Editor ändern, damit nichts verloren geht.' }
    $grp = if ($gChanged) { @(foreach ($n in @($Group | Where-Object { $_ })) { & $Resolver $n }) } else { @($Current.GroupObjects) }
    $sys = if ($sChanged) { $Systems } else { $Current.Systems }
    if ($gChanged) { $ch += "Gruppe(n) $($Current.GroupText) -> $(if ($grp) { @($grp | ForEach-Object { $_.Name }) -join ' oder ' } else { 'alle Benutzer' })" }
    if ($sChanged) { $ch += "Systeme $($script:DUSystemsText[[string]$Current.Systems]) -> $($script:DUSystemsText[$Systems])" }
    [pscustomobject]@{ Changes = $ch; SetFilters = $true; Filters = (New-DUGppFilterXml -Groups $grp -Systems $sys -OrgUnit $Current.OrgUnit) }
}
function Get-DUDriveMapChange {
    # Änderungsplan für Set-DUDriveMap (testbar)
    param($Current, [hashtable]$Bound, [string]$Letter, [string]$Path, [string]$Label, [string[]]$Group, [string]$Systems, [string]$Action, $Reconnect, [scriptblock]$Resolver = { param($n) Resolve-DUGroup $n })
    $ch = @(); $attrs = @{}; $props = @{}
    if ($Bound.ContainsKey('Letter') -and $Letter -and ($Letter.TrimEnd(':').ToUpper() + ':') -ne $Current.Letter) {
        if ($Letter.TrimEnd(':') -notmatch '^[A-Za-z]$') { throw "Ungültiger Laufwerksbuchstabe: $Letter" }
        $L = $Letter.TrimEnd(':').ToUpper(); $props.letter = $L; $props.useLetter = '1'; $attrs.name = "${L}:"; $attrs.status = "${L}:"; $ch += "Buchstabe $($Current.Letter) -> ${L}:" }
    if ($Bound.ContainsKey('Path') -and $Path -and $Path -ne $Current.Path) { $props.path = $Path; $ch += "Ziel $($Current.Path) -> $Path" }
    if ($Bound.ContainsKey('Label') -and $Label -ne $Current.Label) { $props.label = $Label; $ch += "Bezeichnung '$($Current.Label)' -> '$Label'" }
    if ($Bound.ContainsKey('Action') -and $Action -and $Action -ne $Current.ActionCode) { $props.action = $Action; $ch += "Aktion $($Current.ActionCode) -> $Action" }
    if ($Bound.ContainsKey('Reconnect') -and $null -ne $Reconnect -and [bool]$Reconnect -ne [bool]$Current.Reconnect) { $props.persistent = [int][bool]$Reconnect; $ch += "Wiederherstellen $([bool]$Current.Reconnect) -> $([bool]$Reconnect)" }
    $t = Get-DUGppTargetChange -Current $Current -Bound $Bound -Group $Group -Systems $Systems -Resolver $Resolver
    [pscustomobject]@{ Changes = @($ch + $t.Changes); Attrs = $attrs; Props = $props; SetFilters = $t.SetFilters; Filters = $t.Filters }
}
function Remove-DUDriveMap {
    <# .SYNOPSIS  Laufwerkszuordnung aus einer GPO entfernen (per Uid oder Buchstabe). Vorher Sicherung. #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$GpoName, [string]$Uid, [string]$Letter, [string]$ConfigPath, [hashtable]$Config)
    if (-not $Uid -and -not $Letter) { throw '-Uid oder -Letter angeben.' }
    $gpo = @(Get-DUGpo -Name $GpoName)[0]; if (-not $gpo) { throw "GPO '$GpoName' nicht gefunden." }
    $f = Join-Path $gpo.Path 'User\Preferences\Drives\Drives.xml'; if (-not (Test-Path $f)) { throw "In '$GpoName' gibt es keine Laufwerkszuordnungen." }
    if (-not $PSCmdlet.ShouldProcess($GpoName, "Laufwerkszuordnung $(if ($Letter) { $Letter } else { $Uid }) entfernen")) { return }
    Backup-DUGpo -Name $GpoName -Comment 'vor Entfernen Laufwerk' -Config (Get-DUConfigOrDefault $Config $ConfigPath) | Out-Null
    [IO.File]::WriteAllText($f, (Set-DUDrivesXml -Xml (Get-Content $f -Raw -Encoding UTF8) -RemoveUid $Uid -RemoveLetter $Letter), (New-Object Text.UTF8Encoding($false)))
    $ver = Update-DUGpoVersion -Gpo $gpo -User
    Write-DULog "Laufwerkszuordnung $(if ($Letter) { $Letter } else { $Uid }) aus '$GpoName' entfernt (GPO-Version $ver). Hinweis: bereits verbundene Laufwerke bleiben bis zur Abmeldung bzw. bis eine Löschen-Aktion sie trennt." 'OK'
}

# ------------------------------ Freigaben + Vorschläge ------------------------
$script:ShareInventoryBlock = {
    $skip = '^(ADMIN\$|IPC\$|print\$|[A-Z]\$|SYSVOL|NETLOGON|CertEnroll|REMINST|WsusContent|UpdateServicesPackages|WSUSTemp)$'
    $shares = @(try { Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special -and $_.ShareType -eq 'FileSystemDirectory' } } catch { Get-CimInstance Win32_Share | Where-Object { $_.Type -eq 0 } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Path = $_.Path; Description = $_.Description } } })
    foreach ($s in $shares) {
        if ($s.Name -match $skip) { continue }
        $sa = @(try { Get-SmbShareAccess -Name $s.Name -ErrorAction Stop | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" } } catch { })
        $nt = @(try { (Get-Acl -LiteralPath $s.Path -ErrorAction Stop).Access | Where-Object { $_.AccessControlType -eq 'Allow' -and [string]$_.IdentityReference -notmatch '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators|VORDEFINIERT\\Administratoren|CREATOR OWNER|ERSTELLER-BESITZER|NT-AUTORITÄT\\SYSTEM)$' } |
                ForEach-Object { "$($_.IdentityReference):$(if ($_.FileSystemRights -match 'FullControl') { 'Voll' } elseif ($_.FileSystemRights -match 'Modify|Write') { 'Ändern' } else { 'Lesen' })" } | Sort-Object -Unique } catch { })
        $sub = 0; try { $sub = @(Get-ChildItem -LiteralPath $s.Path -Directory -ErrorAction Stop | Select-Object -First 500).Count } catch { }
        [pscustomobject]@{ Server = $env:COMPUTERNAME; Share = $s.Name; Unc = "\\$env:COMPUTERNAME\$($s.Name)"; LocalPath = $s.Path; Description = $s.Description; ShareAccess = ($sa -join '; '); NtfsAccess = ($nt -join '; '); Subfolders = $sub }
    }
}
function Get-DUShareInventory {
    <#
    .SYNOPSIS  Dateifreigaben der Server mit Freigabe- und NTFS-Rechten (ohne Admin-/Systemfreigaben).
    .EXAMPLE   Get-DUShareInventory -ComputerName SERVER01 | Format-Table Unc, NtfsAccess
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $ComputerName) {
        $ctx = Get-DUAdContext
        $ComputerName = @(Search-DUAd -Base $ctx.Dn -Filter '(&(objectCategory=computer)(operatingSystem=*Server*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -Props 'dNSHostName', 'name' | ForEach-Object { if ($_.dNSHostName) { $_.dNSHostName } else { $_.name } })
    }
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:ShareInventoryBlock -Credential $Credential)) {
        if (-not $r.Ok) { Write-DULog "$($r.ComputerName) : Freigaben | FEHLER: $($r.Error)" 'WARN'; continue }
        foreach ($s in @($r.Data)) { if ($s.Share) { $s.Server = ($r.ComputerName -split '\.')[0].ToUpper(); $s.Unc = "\\$($s.Server)\$($s.Share)"; $s } }
    }
}
function Get-DUDriveSuggestionCore {
    # reine Heuristik (testbar): Freigaben + vorhandene Zuordnungen -> Vorschläge
    param([object[]]$Shares, [object[]]$Existing, [bool]$HasRds = $false)
    $used = @{}; foreach ($e in @($Existing | Where-Object { $_.Letter })) { $used[$e.Letter.TrimEnd(':').ToUpper()] = $e.Path }
    $taken = @{}; foreach ($k in $used.Keys) { $taken[$k] = $true }
    $pool = @('M', 'N', 'O', 'Q', 'R', 'U', 'V', 'W', 'F', 'J', 'K')
    $broad = '(?i)(^|\\)(Jeder|Everyone|Authentifizierte Benutzer|Authenticated Users|Domänen-Benutzer|Domain Users|Benutzer|Users|Domänen-Admins|Domain Admins|Administratoren|Administrators|SYSTEM|ERSTELLER-BESITZER|CREATOR OWNER|Organisations-Admins|Enterprise Admins)$'
    $pick = { param($pref, $name)
        foreach ($c in @($pref) + @(([string]$name).Substring(0, 1).ToUpper()) + $pool) { if ($c -and $c -match '^[F-W]$' -and -not $taken[$c]) { $taken[$c] = $true; return "${c}:" } }
        '' }
    foreach ($s in @($Shares | Sort-Object Server, Share)) {
        $n = "$($s.Share) $($s.Description)"
        $ids = @(("$($s.NtfsAccess); $($s.ShareAccess)" -split ';\s*') | Where-Object { $_ } | ForEach-Object { ($_ -split ':')[0].Trim() } | Sort-Object -Unique)
        $specific = @($ids | Where-Object { $_ -and $_ -notmatch $broad -and $_ -notmatch '^S-1-' })
        $exist = @($Existing | Where-Object { $_.Path -and ($_.Path.TrimEnd('\') -ieq $s.Unc -or $_.Path -ilike "$($s.Unc)\*") })
        $cat = ''; $letter = ''; $path = $s.Unc; $target = ''; $sys = "Arbeitsplätze$(if ($HasRds) { ' + Terminalserver' })"; $why = ''
        if ($n -match '(?i)profil|profile|fslogix|upd\b|redirect|umleitung|ordnerumleitung') { $cat = 'nicht verbinden'; $sys = '-'; $why = 'Profil-/Umleitungsablage: wird von Windows selbst verwendet, nicht als Laufwerk verbinden' }
        elseif ($n -match '(?i)backup|sicherung|veeam|wsus|sql|\blogs?\b|deploy|sccm|wds|dfsr|archiv\$|\$$') { $cat = 'nicht verbinden'; $sys = '-'; $why = 'System-/Sicherungsfreigabe oder versteckt ($): Zugriff nur per UNC durch Admins' }
        elseif ($n -match '(?i)home|homes|benutzer|users?\b|privat|persönlich|persoenlich') { $cat = 'Persönliches Laufwerk'; $letter = & $pick 'H' $s.Share; $path = "$($s.Unc)\%USERNAME%"; $target = 'alle Benutzer (Domänen-Benutzer)'; $why = 'je Benutzer eigener Ordner (H: ist üblich); Alternative: Basisordner im Benutzerkonto' }
        elseif ($n -match '(?i)software|install|setup|treiber|driver|\biso\b|tools|\bit\b|admin') { $cat = 'nur IT (optional)'; $letter = & $pick 'I' $s.Share; $target = $(if ($specific) { $specific -join ' oder ' } else { 'IT-Gruppe / Domänen-Admins' }); $sys = 'Arbeitsplätze der IT (auf Servern per UNC)'; $why = 'Installationsquellen: für Anwender nicht nötig' }
        elseif ($n -match '(?i)scan|scanner|fax') { $cat = 'Scanablage'; $letter = & $pick 'S' $s.Share; $target = $(if ($specific) { $specific -join ' oder ' } else { 'alle Benutzer' }); $why = 'Scan-Ziel der Multifunktionsgeräte' }
        elseif ($n -match '(?i)datev') { $cat = 'Anwendung'; $letter = & $pick 'L' $s.Share; $target = $(if ($specific) { $specific -join ' oder ' } else { 'DATEV-Anwender' }); $why = 'DATEV erwartet üblicherweise L: (laut Installation prüfen)' }
        elseif ($n -match '(?i)austausch|transfer|exchange|temp\b|tausch') { $cat = 'Austausch'; $letter = & $pick 'T' $s.Share; $target = 'alle Benutzer'; $why = 'Austauschordner: regelmäßig leeren, keine dauerhafte Ablage' }
        elseif ($n -match '(?i)public|öffentlich|oeffentlich|gemeinsam|allgemein|alle\b|common') { $cat = 'Gemeinsam'; $letter = & $pick 'P' $s.Share; $target = 'alle Benutzer'; $why = 'gemeinsame Ablage für alle' }
        elseif ($specific) { $cat = 'Abteilung/Gruppe'; $letter = & $pick '' $s.Share; $target = $specific -join ' oder '; $why = "Zugriff nur für $($specific -join ', '): Laufwerk nur dieser Gruppe zuordnen (Zielgruppenadressierung)" }
        elseif ($n -match '(?i)daten|data|firma|company|unternehmen|projekt|shared?|ablage|dokument') { $cat = 'Firmendaten'; $letter = & $pick 'G' $s.Share; $target = 'alle Benutzer'; $why = 'zentrale Datenablage' }
        else { $cat = 'Allgemein'; $letter = & $pick 'G' $s.Share; $target = 'alle Benutzer'; $why = 'Freigabe ohne gruppenspezifische Rechte' }
        if ($exist) { $why = "bereits verbunden als $(@($exist | ForEach-Object { "$($_.Letter) ($($_.Source))" }) -join ', '). $why"; if ($letter) { $taken[$letter.TrimEnd(':')] = $false }; $letter = $exist[0].Letter }
        [pscustomobject]@{ Server = $s.Server; Share = $s.Share; Path = $path; Category = $cat; Letter = $letter; Target = $target; Groups = ($specific -join ', '); Systems = $sys; Existing = [bool]$exist; Reason = $why; NtfsAccess = $s.NtfsAccess }
    }
}
function Get-DUDriveSuggestion {
    <#
    .SYNOPSIS  Vorschlag, welche Laufwerke auf welchen Systemen sinnvoll sind - aus den vorhandenen Freigaben (Name, Rechte)
               und den bestehenden Zuordnungen. Grundsatz: Laufwerke nur auf Arbeitsplätzen (und Terminalservern), auf Servern
               und DCs keine Laufwerksbuchstaben (Zugriff per UNC), Zuordnung über Sicherheitsgruppen.
    .EXAMPLE   Get-DUDriveSuggestion | Format-Table Letter, Path, Target, Systems, Reason -Wrap
    #>
    [CmdletBinding()] param([string[]]$ComputerName, [object[]]$Shares, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $Shares) { $Shares = @(Get-DUShareInventory -ComputerName $ComputerName -Config $cfg -Credential $Credential) }
    $existing = @(try { Get-DUDriveMap } catch { Write-DULog "Vorhandene Zuordnungen nicht lesbar: $($_.Exception.Message)" 'WARN' })
    $rds = $false; try { $rds = [bool]@(Search-DUAd -Base (Get-DUAdContext).Dn -Filter '(&(objectClass=serviceConnectionPoint)(cn=TermServLicensing))' -Props 'name' -Max 1).Count } catch { }
    $res = @(Get-DUDriveSuggestionCore -Shares $Shares -Existing $existing -HasRds $rds)
    # doppelte Buchstaben in bestehenden Zuordnungen melden
    foreach ($grp in @($existing | Where-Object { $_.Letter -and -not $_.Disabled -and $_.Action -ne 'Löschen' } | Group-Object Letter | Where-Object { @($_.Group.Path | Sort-Object -Unique).Count -gt 1 })) {
        Write-DULog "Laufwerk $($grp.Name) ist mehrfach mit verschiedenen Zielen belegt: $(@($grp.Group | ForEach-Object { "$($_.Path) [$($_.Filters)]" }) -join ' | ') - ok, wenn die Zielgruppen sich nicht überschneiden" 'WARN'
    }
    $res
}

# ------------------------------- Bericht --------------------------------------
function Export-DUPolicyReport {
    <#
    .SYNOPSIS  Bericht Gruppenrichtlinien, Kennwortrichtlinie (Prüfung), PSOs, Laufwerkszuordnungen und Laufwerksvorschläge (HTML/PDF/CSV).
    .EXAMPLE   Export-DUPolicyReport -Profile Microsoft -Format Html,Pdf -Open
    #>
    [CmdletBinding()]
    param([ValidateSet('Microsoft', 'BSI')][string]$Profile = 'Microsoft', [switch]$NoSuggestions, [ValidateSet('Html', 'Pdf', 'Csv')][string[]]$Format = @('Html', 'Csv'), [string]$Path, [switch]$Open,
          [string]$ConfigPath, [hashtable]$Config, [object]$Data)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $D = if ($Data) { $Data } else {
        $x = @{ Gpos = @(); Check = @(); Pso = @(); Drives = @(); Suggest = @() }
        try { $x.Gpos = @(Get-DUGpo) } catch { Write-DULog "GPOs: $($_.Exception.Message)" 'WARN' }
        try { $x.Pso = @(Get-DUPasswordPolicy) } catch { Write-DULog "Kennwortrichtlinie: $($_.Exception.Message)" 'WARN' }
        try { $x.Check = @(Test-DUPasswordPolicy -Profile $Profile) } catch { Write-DULog "Prüfung: $($_.Exception.Message)" 'WARN' }
        try { $x.Drives = @(Get-DUDriveMap) } catch { Write-DULog "Laufwerke: $($_.Exception.Message)" 'WARN' }
        if (-not $NoSuggestions) { try { $x.Suggest = @(Get-DUDriveSuggestion -Config $cfg) } catch { Write-DULog "Vorschläge: $($_.Exception.Message)" 'WARN' } }
        $x }
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Richtlinien_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    if ('Csv' -in $Format) {
        $c = { param($rows, $n) $f = Join-Path $Path "$n.csv"; @($rows) | Export-Csv -Path $f -Delimiter ';' -NoTypeInformation -Encoding UTF8; $f }
        $files += & $c ($D.Gpos | Select-Object Name, Status, LinkedTo, UserSettings, ComputerSettings, UserVersion, ComputerVersion, WmiFilter, Created, Changed, Guid) '01_GPOs'
        $files += & $c $D.Check '02_Kennwortpruefung'
        $files += & $c $D.Pso '03_Kennwortrichtlinien'
        $files += & $c ($D.Drives | Select-Object Letter, Path, Label, Action, Filters, Source, LinkedTo, Disabled) '04_Laufwerke'
        if ($D.Suggest) { $files += & $c ($D.Suggest | Select-Object Letter, Path, Category, Target, Systems, Existing, Reason, NtfsAccess) '05_Laufwerksvorschlaege' }
    }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
        $tbl = { param($rows, $cols, $heads, $colorCol)
            $rows = @($rows | Where-Object { $_ }); if (-not $rows.Count) { return '<p class="m">keine Daten</p>' }
            $h = '<table><tr>' + (($heads | ForEach-Object { "<th>$(& $enc $_)</th>" }) -join '') + '</tr>'
            foreach ($r in $rows) {
                $h += '<tr>' + (($cols | ForEach-Object { $v = $r.$_; $st = ''
                    if ($_ -eq $colorCol) { $st = switch ([string]$v) { 'Kritisch' { " style='background:#EF9A9A;font-weight:600'" } 'Warnung' { " style='background:#FFE082'" } 'Hinweis' { " style='background:#E3F2FD'" } 'OK' { " style='background:#C8E6C9'" } default { '' } } }
                    "<td$st>$(& $enc $v)</td>" }) -join '') + '</tr>' }
            $h + '</table>' }
        $crit = @($D.Check | Where-Object Bewertung -eq 'Kritisch').Count; $warn = @($D.Check | Where-Object Bewertung -eq 'Warnung').Count
        $b = Get-DUPasswordBaseline $Profile
        $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Gruppenrichtlinien, Kennwörter und Laufwerke</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:28px}
table{border-collapse:collapse;margin:6px 0 12px}td,th{border:1px solid #ccc;padding:3px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#777}
.kpi span{display:inline-block;padding:8px 16px;margin-right:8px;border-radius:4px;font-size:16px;font-weight:600;background:#eef3f8}
@media print{body{margin:0;font-size:10px}table{font-size:9px}tr{page-break-inside:avoid}td,span{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>Gruppenrichtlinien, Kennwortrichtlinie und Laufwerke</h1>
<p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate - Prüfprofil: $(& $enc $b.Source)</p>
<p class="kpi"><span>GPOs $(@($D.Gpos).Count)</span><span>nicht verknüpft $(@($D.Gpos | Where-Object Links -eq 0).Count)</span><span style="background:#EF9A9A">Kritisch $crit</span><span style="background:#FFE082">Warnung $warn</span><span>Laufwerke $(@($D.Drives).Count)</span></p>
<h2>Kennwortrichtlinie: Prüfung</h2>$(& $tbl $D.Check @('Richtlinie', 'Einstellung', 'Ist', 'Empfehlung', 'Bewertung', 'Hinweis') @('Richtlinie', 'Einstellung', 'Ist', 'Empfehlung', 'Bewertung', 'Hinweis') 'Bewertung')
<h2>Kennwortrichtlinien (Domäne und PSOs)</h2>$(& $tbl $D.Pso @('Name', 'Type', 'Precedence', 'AppliesTo', 'MinLength', 'History', 'Complexity', 'MaxAgeDays', 'LockoutThreshold', 'LockoutMinutes', 'ObservationMinutes') @('Name', 'Art', 'Rang', 'gilt für', 'Länge', 'Chronik', 'Komplexität', 'max. Alter (0=nie)', 'Sperre nach', 'Sperrdauer Min.', 'Zähler Min.'))
<h2>Gruppenrichtlinien</h2>$(& $tbl $D.Gpos @('Name', 'Status', 'LinkedTo', 'UserSettings', 'ComputerSettings', 'Changed') @('Name', 'Status', 'verknüpft mit', 'Benutzer-Einstellungen', 'Computer-Einstellungen', 'geändert'))
<h2>Laufwerkszuordnungen</h2>$(& $tbl ($D.Drives | Sort-Object Letter) @('Letter', 'Path', 'Label', 'Action', 'Filters', 'Source', 'LinkedTo') @('LW', 'Ziel', 'Bezeichnung', 'Aktion', 'Zielgruppe', 'Quelle', 'GPO verknüpft mit'))
<h2>Vorschlag: Laufwerke je System</h2>
<p><b>Grundsätze:</b> Laufwerksbuchstaben nur für Benutzer an <b>Arbeitsplätzen</b> (und Terminalservern), zugeordnet per Gruppenrichtlinie und <b>Sicherheitsgruppe</b> (je Abteilung eine Gruppe, die auch die NTFS-Rechte trägt). Auf <b>Servern und Domänencontrollern keine Laufwerke</b> - Dienste und Admins greifen per UNC zu; verbundene Laufwerke auf Servern erleichtern Verschlüsselungstrojanern die Ausbreitung. Feste Buchstaben domänenweit gleich halten (z. B. H: persönlich, G: Firmendaten, P: gemeinsam, S: Scans, T: Austausch), A-E und lokale USB-Buchstaben meiden, Anmeldeskripte mit „net use“ durch GPO ersetzen.</p>
$(& $tbl $D.Suggest @('Letter', 'Path', 'Category', 'Target', 'Systems', 'Reason') @('LW', 'Ziel', 'Art', 'für', 'Systeme', 'Begründung'))
</body></html>
"@
        $hf = Join-Path $Path 'Richtlinien.html'
        [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
        if ('Html' -in $Format) { $files += $hf }
        if ('Pdf' -in $Format) { $ok = $false; try { $files += (ConvertTo-DUPdf -HtmlPath $hf -PdfPath (Join-Path $Path 'Richtlinien.pdf')).FullName; $ok = $true } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' }
            if ('Html' -notin $Format) { if ($ok) { Remove-Item -LiteralPath $hf -Force -ErrorAction SilentlyContinue } else { $files += $hf } } }
    }
    Write-DULog "Richtlinienbericht: $(@($files).Count) Dateien in $Path" 'OK'
    if ($Open) { $h = @($files | Where-Object { $_ -like '*.html' })[0]; if (-not $h) { $h = @($files)[0] }; if ($h) { Start-Process $h } }
    Get-Item $Path
}
