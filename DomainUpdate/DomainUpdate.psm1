#Requires -Version 5.1
<#
    DomainUpdate - zentrales Push-Update für Domänen-Arbeitsstationen
    Windows-Updates (WU-API / WSUS) + Third-Party (winget, optional Chocolatey)

    Ablauf pro Client (parallel über Invoke-Command / WinRM):
      1. Worker-Skript + Job-Datei nach C:\ProgramData\DomainUpdate kopieren
      2. Einmaligen geplanten Task als SYSTEM starten (nötig, da die WU-API in
         WinRM-Sitzungen keine Downloads/Installationen erlaubt)
      3. Auf result.json warten, Ergebnis zurückgeben, Task entfernen
      4. Zentral: Neustart-Steuerung, Logs, CSV/HTML-Report, Software-Inventar
#>

$script:ModuleRoot = $PSScriptRoot
$script:LogFile    = $null
$script:DUPort     = 5985
$script:PSDefaultParameterValues = @{}
# Edition: 'Domain' (WinDomain Toolkit) oder 'Lokal' (Lokal-Update-Tool, Einzelplatz ohne Domäne).
# Das Lokal-Paket enthält DomainUpdate\Edition.psd1 (wird von Tools\Build-LokalUpdate.ps1 erzeugt); ohne Datei bleibt alles wie bisher.
$script:DUEdition = 'Domain'; $script:DUProductName = 'WinDomain Toolkit'; $script:DUEditionVersion = ''
$script:DUEditionFile = Join-Path $PSScriptRoot 'Edition.psd1'
if (Test-Path -LiteralPath $script:DUEditionFile) {
    try { $e = Import-PowerShellDataFile -Path $script:DUEditionFile; if ([string]$e.Edition -eq 'Lokal') { $script:DUEdition = 'Lokal'; $script:DUProductName = if ($e.Name) { [string]$e.Name } else { 'Lokal-Update-Tool' }; $script:DUEditionVersion = [string]$e.Version } } catch { }
}

# =============================================================================
# Hilfsfunktionen (privat)
# =============================================================================
function Write-DULog {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK')][string]$Level = 'INFO'
    )
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1,-5}] {2}' -f (Get-Date), $Level, $Message
    if ($script:LogFile) { Add-Content -Path $script:LogFile -Value $line -Encoding UTF8 }
    $color = @{ INFO = 'Gray'; WARN = 'Yellow'; ERROR = 'Red'; OK = 'Green' }[$Level]
    Write-Host $line -ForegroundColor $color
}

function Test-DUIsLocal {
    param([string]$Name)
    $n = $Name.Trim().ToLower()
    $local = @('localhost', '.', '127.0.0.1', '::1', $env:COMPUTERNAME.ToLower())
    try { $local += ([System.Net.Dns]::GetHostEntry('localhost').HostName).ToLower() } catch { }
    try { $local += ([System.Net.Dns]::GetHostName()).ToLower() } catch { }
    if ($env:USERDNSDOMAIN) { $local += ('{0}.{1}' -f $env:COMPUTERNAME, $env:USERDNSDOMAIN).ToLower() }
    $local -contains $n
}

function Test-DUIsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function ConvertTo-DUHtmlEncoded {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

# =============================================================================
# Öffentliche Funktionen
# =============================================================================
function Read-DUJsonArray {
    <# Liest eine JSON-Datei und gibt die Elemente einzeln aus. Windows PowerShell 5.1 liefert ein JSON-Array als EIN Objekt -
       ohne Auflösen landen alle Einträge in einem Element (Ursache "bekannt geht verloren", v4.8.1). Verschachtelte Arrays werden geglättet. #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if (-not $raw -or -not $raw.Trim()) { return }
    $o = $raw | ConvertFrom-Json
    $out = New-Object System.Collections.Generic.List[object]
    $flat = { param($v) if ($v -is [System.Array]) { foreach ($i in $v) { & $flat $i } } elseif ($null -ne $v) { $out.Add($v) } }
    & $flat $o
    foreach ($x in $out) { $x }
}
function Invoke-DUMigration {
    <#
    .SYNOPSIS  Übernimmt eine bestehende Installation auf die aktuelle Version (läuft automatisch beim ersten Laden, idempotent).
               - sichert vorher Config\*.psd1/*.json nach Config\Backup\<Zeit>_vor_<Version>\
               - legt die Konfiguration nur an, wenn sie fehlt (aus DomainUpdate.config.default.psd1) - bestehende wird NIE überschrieben
               - verschiebt alte Startdateien aus dem Hauptordner (ab v3.5.1 in Unterordnern) in die Sicherung
               - prüft geplante Tasks unter \DomainUpdate\ auf Pfade, die es nicht mehr gibt
               Daten (Reports, Cache, MAC-Tabelle, Systemdetails, Sperrliste, Verlauf) bleiben, wo sie sind.
    .PARAMETER Force  Auch ausführen, wenn für diese Version schon migriert wurde.
    #>
    [CmdletBinding()]
    param([switch]$Force)
    $ver = [string](Import-PowerShellDataFile (Join-Path $script:ModuleRoot 'DomainUpdate.psd1')).ModuleVersion
    $cdir = Join-Path $script:ModuleRoot 'Config'
    $marker = Join-Path $cdir 'migration.json'
    $done = $null; if (Test-Path $marker) { try { $done = Get-Content $marker -Raw -Encoding UTF8 | ConvertFrom-Json } catch { } }
    if (-not $Force -and $done -and [string]$done.Version -eq $ver) { return }
    $steps = New-Object System.Collections.Generic.List[string]
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $mlog = Join-Path $cdir 'Backup\migration.log'
    $log = { param($m, $l = 'INFO') $steps.Add("[$l] $m")
        try { New-Item -ItemType Directory -Path (Split-Path $mlog) -Force | Out-Null; Add-Content -Path $mlog -Value ('{0:yyyy-MM-dd HH:mm:ss} [{1,-5}] Migration {2} | {3}' -f (Get-Date), $l, $ver, $m) -Encoding UTF8 } catch { }
        try { Write-DULog "Migration $ver | $m" $l } catch { } }
    $bak = Join-Path $cdir "Backup\$($stamp)_vor_$ver"
    # 1) Sicherung
    $toSave = @(Get-ChildItem $cdir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.psd1', '.json' -and $_.Name -notin 'migration.json', 'DomainUpdate.config.default.psd1' })
    if ($toSave) {
        New-Item -ItemType Directory -Path $bak -Force | Out-Null
        foreach ($f in $toSave) { Copy-Item -LiteralPath $f.FullName -Destination $bak -Force }
        & $log "Sicherung: $($toSave.Count) Dateien nach $bak"
    }
    # 2) Konfiguration nur anlegen, wenn sie fehlt
    $cfgFile = Join-Path $cdir 'DomainUpdate.config.psd1'; $def = Join-Path $cdir 'DomainUpdate.config.default.psd1'
    if (-not (Test-Path $cfgFile) -and (Test-Path $def)) { Copy-Item -LiteralPath $def -Destination $cfgFile; & $log 'Konfiguration fehlte - aus der Vorlage DomainUpdate.config.default.psd1 angelegt.' 'OK' }
    elseif (Test-Path $cfgFile) { & $log 'Bestehende Konfiguration bleibt unverändert (neue Einstellungen gelten mit ihren Standardwerten aus der Vorlage).' }
    # 3) alte Startdateien im Hauptordner (vor v3.5.1) in die Sicherung verschieben
    $root = Split-Path $script:ModuleRoot -Parent
    $old = 'Scan-Lokal', 'Update-Lokal', 'Update-Verlauf', 'Update-Cache-Leeren', 'Ring-Ausfuehren', 'Installation-Pruefen', 'Cache-Einrichten',
           'Neustart-Jetzt', 'Neustart-Planen', 'Neustart-Anzeigen', 'Aufwecken', 'MAC-Tabelle', 'Software-Installieren', 'Software-Deinstallieren',
           'System-Details', 'System-Export', 'Netzwerk-Domaene-Doku', 'Compliance-Dashboard', 'WinRM-GPO-Erstellen', 'WinRM-Aktivieren',
           'WinRM-Diagnose', 'RSAT-Installieren', 'gMSA-Einrichten', 'Skripte-Signieren'
    $moved = @()
    foreach ($n in $old) {
        $f = Join-Path $root "$n.cmd"
        if (Test-Path -LiteralPath $f) {
            $dst = Join-Path $bak 'Alte-Startdateien'; New-Item -ItemType Directory -Path $dst -Force | Out-Null
            try { Move-Item -LiteralPath $f -Destination $dst -Force; $moved += $n } catch { & $log "Konnte $n.cmd nicht verschieben: $($_.Exception.Message)" 'WARN' }
        }
    }
    if ($moved) { & $log "$($moved.Count) alte Startdateien aus dem Hauptordner nach $bak\Alte-Startdateien verschoben (neu: Unterordner Updates, Neustart, Software, Dokumentation, Einrichtung). Verknüpfungen darauf bitte neu anlegen." 'WARN' }
    # 3b) ab v5.1: Freigaben für Funktionsupdates/Hauptversionen (Config\Approvals.json wird erst beim ersten Eintrag angelegt)
    if (-not (Test-Path (Join-Path $cdir 'Approvals.json'))) {
        & $log 'Neu ab 5.1: Windows-Funktionsupdates und neue winget-Hauptversionen nur nach Freigabe (GUI Updates und Software > Freigaben, Updates\Freigaben.cmd). Ohne Freigabe halten die Clients ab dem nächsten Lauf ihre Windows-Version (FeatureUpdates.Manage).'
    }
    # 3c) ab v5.6: Selbstaktualisierung aus GitHub (Config\SelfUpdate.json entsteht bei der ersten Abfrage)
    if (-not (Test-Path (Join-Path $cdir 'SelfUpdate.json'))) {
        & $log 'Neu ab 5.6: Das Tool sucht beim Start der Oberfläche einmal täglich auf GitHub nach einer neuen Version und installiert sie erst nach Ihrer Genehmigung (Hilfe > Nach neuer Version suchen, Tool-Aktualisieren.cmd). Abschalten: SelfUpdate.Mode = ''Off''.'
    }
    # 4) geplante Tasks prüfen (Ring-Zeitpläne zeigen auf Start-DomainUpdate.ps1 im Hauptordner - unverändert)
    if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
        foreach ($t in @(Get-ScheduledTask -TaskPath '\DomainUpdate\' -ErrorAction SilentlyContinue)) {
            foreach ($a in @($t.Actions)) {
                foreach ($m in [regex]::Matches([string]$a.Arguments, '-(?:File|ConfigPath)\s+"([^"]+)"')) {
                    $pth = $m.Groups[1].Value
                    if (-not (Test-Path -LiteralPath $pth)) { & $log "Task $($t.TaskName): Pfad nicht gefunden: $pth - bitte Zeitplan in der GUI (Automatik) neu einrichten." 'WARN' }
                }
            }
        }
        & $log 'Geplante Tasks geprüft.'
    }
    & $log 'Datenpfade (Reports, Cache, MAC-Tabelle, Systemdetails, Sperrliste, Verlauf, Worker auf den Clients) bleiben unverändert.'
    try { [pscustomobject]@{ Version = $ver; Date = (Get-Date).ToString('s'); Backup = $(if (Test-Path $bak) { $bak } else { '' }); Steps = @($steps) } | ConvertTo-Json -Depth 3 | Set-Content -Path $marker -Encoding UTF8 } catch { }
    @($steps)
}

function Import-DUConfig {
    <#
    .SYNOPSIS  Lädt die Konfiguration (psd1). Ohne Pfad wird die Modul-Standardkonfiguration verwendet.
    #>
    [CmdletBinding()]
    param([string]$Path)
    if (-not $Path) { $Path = Join-Path $script:ModuleRoot 'Config\DomainUpdate.config.psd1' }
    if (-not $script:DUMigrated) { $script:DUMigrated = $true; try { Invoke-DUMigration | Out-Null } catch { Write-Warning "Migration: $($_.Exception.Message)" } }
    if (-not (Test-Path $Path)) { throw "Konfiguration nicht gefunden: $Path" }
    $cfg = Import-PowerShellDataFile -Path $Path
    # Neue Einstellungen (Vorlage) ergänzen, ohne vorhandene Werte zu ändern
    $defFile = Join-Path $script:ModuleRoot 'Config\DomainUpdate.config.default.psd1'
    if ((Test-Path $defFile) -and ((Resolve-Path $defFile).ProviderPath -ne (Resolve-Path $Path).ProviderPath)) {
        try {
            $def = Import-PowerShellDataFile -Path $defFile
            foreach ($k in $def.Keys) {
                if (-not $cfg.ContainsKey($k)) { $cfg[$k] = $def[$k] }
                elseif ($cfg[$k] -is [hashtable] -and $def[$k] -is [hashtable]) { foreach ($k2 in $def[$k].Keys) { if (-not $cfg[$k].ContainsKey($k2)) { $cfg[$k][$k2] = $def[$k][$k2] } } }
            }
        } catch { }
    }
    $cfg._ConfigPath = (Resolve-Path $Path).ProviderPath
    $cfg._ConfigDir  = Split-Path $cfg._ConfigPath
    # WinRM über HTTPS (optional): gilt für alle Invoke-Command-Aufrufe des Moduls
    $script:DUPort = if ($cfg.Execution.WinRMPort) { [int]$cfg.Execution.WinRMPort } else { 5985 }
    if ($cfg.Execution.UseSSL) {
        if ($script:DUPort -eq 5985) { $script:DUPort = 5986; $cfg.Execution.WinRMPort = 5986 }
        $script:PSDefaultParameterValues['Invoke-Command:UseSSL'] = $true
        $script:PSDefaultParameterValues['Invoke-Command:Port'] = $script:DUPort
    }
    else { $script:PSDefaultParameterValues.Remove('Invoke-Command:UseSSL'); $script:PSDefaultParameterValues.Remove('Invoke-Command:Port') }
    # Fehlende Bereiche ergänzen (ältere Konfigurationen)
    foreach ($k in 'Vulnerability', 'Notify', 'Rings', 'WakeOnLan', 'Compliance', 'Cache', 'FeatureUpdates') { if (-not $cfg.ContainsKey($k)) { $cfg[$k] = @{} } }
    # Server-Cache: Freigabe automatisch aus dem Namen des Update-Servers ableiten
    if ($cfg.Cache.Enabled -and -not $cfg.Cache.Share) {
        $dn = try { (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).Domain } catch { $env:USERDNSDOMAIN }
        $cfg.Cache.Share = "\\$($env:COMPUTERNAME)$(if ($dn -and $dn -ne 'WORKGROUP') { ".$dn" })\DomainUpdateCache$"
    }
    if ($cfg.Cache.Enabled -and -not $cfg.Cache.Path) { $cfg.Cache.Path = 'C:\DomainUpdate\Cache\Content' }
    # Zentral gesperrte Updates (Config\Blocked.json) in die Ausschlusslisten übernehmen
    $bf = Join-Path $cfg._ConfigDir 'Blocked.json'
    if (Test-Path $bf) {
        foreach ($b in @(Read-DUJsonArray -Path $bf)) {
            if (-not $b) { continue }
            if ($b.Type -eq 'WindowsUpdate') { $cfg.WindowsUpdate.ExcludeKB = @($cfg.WindowsUpdate.ExcludeKB) + $b.Id | Where-Object { $_ } }
            else { $cfg.Winget.ExcludeIds = @($cfg.Winget.ExcludeIds) + $b.Id | Where-Object { $_ }; $cfg.Chocolatey.ExcludeIds = @($cfg.Chocolatey.ExcludeIds) + $b.Id | Where-Object { $_ } }
        }
    }
    $cfg
}

function Get-DUTargetComputer {
    <#
    .SYNOPSIS  Ermittelt Computer aus dem Active Directory: Arbeitsstationen, Server oder beides.
    .PARAMETER Type  Workstations (Standard), Servers oder All
    .EXAMPLE   Get-DUTargetComputer -SearchBase 'OU=Clients,DC=firma,DC=local' -MaxLastLogonDays 30
    .EXAMPLE   Get-DUTargetComputer -Type Servers
    #>
    [CmdletBinding()]
    param(
        [string]$SearchBase,
        [string]$LdapFilter,
        [ValidateSet('Workstations', 'Servers', 'All')][string]$Type = 'Workstations',
        [bool]$ExcludeServers = $true,
        [int]$MaxLastLogonDays = 30,
        [string[]]$ExcludeComputers = @(),
        [string]$Server
    )
    if (-not (Get-Module -ListAvailable ActiveDirectory)) {
        throw 'Das Modul ActiveDirectory (RSAT) fehlt. Installation: Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0  bzw. Install-WindowsFeature RSAT-AD-PowerShell'
    }
    Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false

    $filter = '(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(operatingSystem=Windows*)'
    if (-not $PSBoundParameters.ContainsKey('Type') -and $PSBoundParameters.ContainsKey('ExcludeServers') -and -not $ExcludeServers) { $Type = 'All' }
    switch ($Type) {
        'Workstations' { $filter += '(!(operatingSystem=*Server*))' }
        'Servers'      { $filter += '(operatingSystem=*Server*)' }
    }
    if ($LdapFilter)     { $filter += $LdapFilter }
    $filter += ')'

    $p = @{ LDAPFilter = $filter; Properties = 'OperatingSystem', 'OperatingSystemVersion', 'LastLogonDate', 'DNSHostName', 'userAccountControl' }
    if ($SearchBase) { $p.SearchBase = $SearchBase }
    if ($Server)     { $p.Server = $Server }

    $limit = if ($MaxLastLogonDays -gt 0) { (Get-Date).AddDays(-$MaxLastLogonDays) } else { [datetime]::MinValue }

    Get-ADComputer @p | Where-Object {
        $n = $_.Name
        ($_.LastLogonDate -ge $limit) -and -not ($ExcludeComputers | Where-Object { $n -like $_ })
    } | ForEach-Object {
        [pscustomobject]@{
            Name            = $_.Name
            DNSHostName     = if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name }
            OperatingSystem = $_.OperatingSystem
            OSVersion       = $_.OperatingSystemVersion
            Role            = if ($_.userAccountControl -band 8192) { 'DC' } elseif ($_.OperatingSystem -like '*Server*') { 'Server' } else { 'Client' }
            LastLogonDate   = $_.LastLogonDate
            DistinguishedName = $_.DistinguishedName
        }
    } | Sort-Object Name
}

function Test-DUReachability {
    <#
    .SYNOPSIS  Prüft parallel per TCP, ob der WinRM-Port erreichbar ist, und nennt den Grund, falls nicht.
    .OUTPUTS   ComputerName, Reachable, Address, Reason
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][string[]]$ComputerName,
        [int]$Port = 5985,
        [int]$TimeoutMs = 3000
    )
    begin { $all = New-Object System.Collections.Generic.List[string] }
    process { foreach ($c in $ComputerName) { $all.Add($c) } }
    end {
        # 1. DNS parallel auflösen
        $items = foreach ($c in $all) {
            [pscustomobject]@{ Name = $c; Dns = [System.Net.Dns]::GetHostAddressesAsync($c); Ip = $null; Client = $null; Task = $null; Reason = '' }
        }
        try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($items.Dns), $TimeoutMs) } catch { }

        # 2. TCP-Verbindung parallel aufbauen
        foreach ($i in $items) {
            if (-not $i.Dns.IsCompleted -or $i.Dns.IsFaulted -or -not $i.Dns.Result) { $i.Reason = 'DNS-Name nicht auflösbar'; continue }
            $i.Ip = $i.Dns.Result | Sort-Object { if ($_.AddressFamily -eq 'InterNetwork') { 0 } else { 1 } } | Select-Object -First 1
            $i.Client = New-Object System.Net.Sockets.TcpClient($i.Ip.AddressFamily)
            $i.Task = $i.Client.ConnectAsync($i.Ip, $Port)
        }
        $tasks = @($items | Where-Object Task | ForEach-Object Task)
        if ($tasks) { try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$tasks, $TimeoutMs) } catch { } }

        foreach ($i in $items) {
            $ok = $false
            if ($i.Task) {
                if ($i.Task.IsCompleted -and -not $i.Task.IsFaulted -and $i.Client.Connected) { $ok = $true }
                elseif ($i.Task.IsFaulted) {
                    $se = $i.Task.Exception.InnerException
                    $code = if ($se -is [System.Net.Sockets.SocketException]) { [string]$se.SocketErrorCode } else { '' }
                    $i.Reason = switch ($code) {
                        'ConnectionRefused' { "Rechner antwortet, Port $Port geschlossen (WinRM-Dienst aus / nicht konfiguriert)" }
                        'HostUnreachable'   { 'Rechner nicht erreichbar (Netz/Route)' }
                        'NetworkUnreachable'{ 'Netz nicht erreichbar' }
                        'TimedOut'          { "Zeitüberschreitung (Firewall blockiert Port $Port oder Rechner aus)" }
                        default             { "Verbindungsfehler: $($se.Message)" }
                    }
                }
                else { $i.Reason = "Zeitüberschreitung (Firewall blockiert Port $Port oder Rechner aus)" }
                try { $i.Client.Close() } catch { }
            }
            [pscustomobject]@{ ComputerName = $i.Name; Reachable = $ok; Address = [string]$i.Ip; Reason = $i.Reason }
        }
    }
}

# Skriptblock, der remote auf jedem Client läuft
$script:RemoteBlock = {
    param([string]$WorkerText, [string]$JobJson, [string]$WorkDir, [int]$TimeoutMinutes, [string]$InstallerText, [string]$ScheduledJobJson)
    $ErrorActionPreference = 'Stop'
    $taskName = 'DomainUpdate-Worker'
    $upgrade = $null
    try {
        # ab v5.8: dauerhaft installierten Worker (geplanter Task DomainUpdate-Scheduled) bei jedem Scan/Update auf die aktuelle Version bringen
        # (Worker.ps1, version.txt, job-scheduled.json, Task). Fehler hier brechen den eigentlichen Lauf nicht ab.
        if ($InstallerText -and $ScheduledJobJson -and ((Get-ScheduledTask -TaskName 'DomainUpdate-Scheduled' -ErrorAction SilentlyContinue) -or (Test-Path (Join-Path $WorkDir 'job-scheduled.json')))) {
            try {
                . ([scriptblock]::Create($InstallerText)) -LibraryOnly
                $u = Install-DUClientCore -WorkerText $WorkerText -JobJson $ScheduledJobJson -WorkDir $WorkDir
                $upgrade = [pscustomobject]@{ Action = [string]$u.Action; Version = [string]$u.Version; PreviousVersion = [string]$u.PreviousVersion; Error = [string]$u.Error; Steps = @($u.Steps) }
            }
            catch { $upgrade = [pscustomobject]@{ Action = 'Failed'; Version = ''; PreviousVersion = ''; Error = $_.Exception.Message; Steps = @() } }
            $ErrorActionPreference = 'Stop'
        }
        if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
        # Nur SYSTEM und Administratoren dürfen den Arbeitsordner beschreiben
        & icacls.exe $WorkDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

        $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($existing -and $existing.State -eq 'Running') {
            # Selbstheilung: ein Lauf, der weit über dem Zeitlimit hängt (z. B. nach Abbruch der Verbindung), wird beendet
            $since = try { (Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction Stop).LastRunTime } catch { $null }
            if ($since -and ((Get-Date) - $since).TotalMinutes -gt ($TimeoutMinutes + 15)) {
                Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 2
            }
            else { throw "Ein DomainUpdate-Lauf ist auf diesem Client bereits aktiv (seit $(if ($since) { $since.ToString('HH:mm') } else { '?' }))." }
        }
        if ($existing) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }

        $workerPath = Join-Path $WorkDir 'Worker.ps1'
        $resultPath = Join-Path $WorkDir 'result.json'
        Set-Content -Path $workerPath -Value $WorkerText -Encoding UTF8
        Set-Content -Path (Join-Path $WorkDir 'job.json') -Value $JobJson -Encoding UTF8
        # vorheriges Log aufheben (Fehlersuche), statt es zu löschen
        if (Test-Path (Join-Path $WorkDir 'worker.log')) { Move-Item (Join-Path $WorkDir 'worker.log') (Join-Path $WorkDir 'worker.prev.log') -Force -ErrorAction SilentlyContinue }
        Remove-Item $resultPath, (Join-Path $WorkDir 'status.txt'), (Join-Path $WorkDir 'dl.txt'), (Join-Path $WorkDir 'cancel.txt') -ErrorAction SilentlyContinue

        $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$workerPath`" -WorkDir `"$WorkDir`""
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                        -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeoutMinutes) -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName $taskName

        $deadline = (Get-Date).AddMinutes($TimeoutMinutes + 2)
        $started = Get-Date; $notRunning = 0
        while (-not (Test-Path $resultPath)) {
            if ((Get-Date) -gt $deadline) {
                Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                throw "Zeitüberschreitung nach $TimeoutMinutes Minuten."
            }
            if (Test-Path (Join-Path $WorkDir 'cancel.txt')) {
                Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                Remove-Item (Join-Path $WorkDir 'cancel.txt') -ErrorAction SilentlyContinue
                throw 'Abgebrochen (vom Update-Server angefordert).'
            }
            # Task beendet, aber kein Ergebnis? Dann nicht bis zur Zeitüberschreitung warten
            if (((Get-Date) - $started).TotalSeconds -gt 20) {
                $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                if (-not $t -or $t.State -ne 'Running') { $notRunning++ } else { $notRunning = 0 }
                if ($notRunning -ge 3 -and -not (Test-Path $resultPath)) {
                    $code = try { '0x{0:X8}' -f [int](Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction Stop).LastTaskResult } catch { '?' }
                    $last = try { @(Get-Content (Join-Path $WorkDir 'worker.log') -Tail 1 -ErrorAction Stop)[0] } catch { '' }
                    throw "Worker-Task wurde ohne Ergebnis beendet (Zustand $(if ($t) { $t.State } else { 'fehlt' }), Code $code). Letzte Zeile worker.log: $last"
                }
            }
            Start-Sleep -Seconds 5
        }
        Start-Sleep -Seconds 1
        $json = Get-Content $resultPath -Raw -Encoding UTF8
        [pscustomobject]@{ Ok = $true; Json = $json; Error = $null; WorkerUpgrade = $upgrade }
    }
    catch {
        [pscustomobject]@{ Ok = $false; Json = $null; Error = $_.Exception.Message; WorkerUpgrade = $upgrade }
    }
    finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Add-DUResultRow {
    # Wandelt ein Worker-Ergebnis (JSON) in Summary-/Detail-/Inventarzeilen um
    param([string]$ComputerName, [string]$Json, $Summary, $Details, $Inventory)
    $c = $ComputerName
    $d = $Json | ConvertFrom-Json
    $wu = $d.WindowsUpdate; $wg = $d.Winget; $ch = $d.Chocolatey

    $errors = @($d.FatalError, $wu.Error, $wg.Error, $ch.Error) | Where-Object { $_ -and $_ -notmatch 'nicht installiert|nicht gefunden' }
    $failed = [int]$wu.Failed + [int]$wg.Failed + [int]$ch.Failed
    $status = if ($d.FatalError) { 'Failed' } elseif ($failed -gt 0 -or $errors) { 'Partial' } else { 'Success' }

    $row = [pscustomobject]@{
        ComputerName     = $c
        Status           = $status
        OS               = $d.OS
        OSBuild          = $d.OSBuild
        LoggedOnUser     = $d.LoggedOnUser
        WindowsVersion   = [string]$d.WindowsVersion
        FeatureTarget    = [string]$d.FeatureTarget
        WU_Found         = [int]$wu.Found
        WU_Installed     = [int]$wu.Installed
        WU_Failed        = [int]$wu.Failed
        Winget_Found     = [int]$wg.Found
        Winget_Upgraded  = [int]$wg.Upgraded
        Winget_Installed = [int]$wg.Installed
        Winget_Failed    = [int]$wg.Failed
        Choco_Upgraded   = [int]$ch.Upgraded
        RebootRequired   = [bool]$d.RebootRequired
        RebootAction     = ''
        Error            = ($errors -join ' | ')
        Start            = $d.StartTime
        End              = $d.EndTime
    }
    $summary.Add($row)

    foreach ($u in @($wu.Updates)) {
        if (-not $u) { continue }
        $details.Add([pscustomobject]@{ ComputerName = $c; Type = 'WindowsUpdate'; Name = $u.Title; Id = $u.KB
            Version = ''; Available = ''; Severity = $u.Severity; CVEs = $u.CVEs; Categories = $u.Categories
            Action = $u.Action; Result = $u.Result; Source = [string]$u.Source; Files = (@($u.Files) -join ' ') })
    }
    foreach ($src in @(@{ T = 'Winget'; D = $wg }, @{ T = 'Chocolatey'; D = $ch })) {
        foreach ($p in @($src.D.Packages)) {
            if (-not $p) { continue }
            $details.Add([pscustomobject]@{ ComputerName = $c; Type = $src.T; Name = $p.Name; Id = $p.Id
                Version = $p.Version; Available = $p.Available; Severity = ''; CVEs = ''; Categories = ''
                Action = $p.Action; Result = $p.Result; Source = [string]$p.Source; Files = '' })
        }
    }
    foreach ($i in @($d.Inventory)) {
        if (-not $i) { continue }
        $inventory.Add([pscustomobject]@{ ComputerName = $c; Name = $i.Name; Version = $i.Version
            Publisher = $i.Publisher; InstallDate = $i.InstallDate; Architecture = $i.Architecture; CollectedAt = $d.EndTime })
    }
    $row.PSObject.Properties.Add((New-Object System.Management.Automation.PSNoteProperty('WorkerVersion', [string]$d.WorkerVersion)))
    $row.PSObject.Properties.Add((New-Object System.Management.Automation.PSNoteProperty('RunType', [string]$d.RunType)))
    if ($d.RebootAction) { $row.RebootAction = $d.RebootAction }
    $row
}

function Get-DUWorkerText { Get-Content (Join-Path $script:ModuleRoot 'Private\Worker.ps1') -Raw -Encoding UTF8 }

function Get-DUWorkerVersion {
    if ((Get-DUWorkerText) -match 'DU-WORKER-VERSION:\s*([\d\.]+)') { $Matches[1] } else { '0.0.0' }
}

function New-DUJobJson {
    param([Parameter(Mandatory)][hashtable]$Config, [bool]$ScanOnly, [switch]$Scheduled, [hashtable]$Selection)
    $job = [ordered]@{
        ScanOnly      = $ScanOnly
        Inventory     = [bool]$Config.Execution.Inventory
        WindowsUpdate = $Config.WindowsUpdate
        Winget        = $Config.Winget
        Chocolatey    = $Config.Chocolatey
        FeatureUpdates = $Config.FeatureUpdates
        Approvals     = @()
    }
    # Freigaben (Funktionsupdates, winget-Hauptversionen); Ringe werden hier in Computernamen aufgelöst
    try { $job.Approvals = @(Get-DUApprovalJob -Config $Config) } catch { Write-DULog "Freigaben konnten nicht gelesen werden: $($_.Exception.Message)" 'WARN' }
    if ($Config.Cache.Enabled -and $Config.Cache.Share -and (Test-Path -LiteralPath $Config.Cache.Share)) { $job.Cache = @{ Share = [string]$Config.Cache.Share } }
    if ($Selection) {
        # Schlüssel = kurzer Computername (wie $env:COMPUTERNAME auf dem Client)
        $sel = [ordered]@{}
        foreach ($k in $Selection.Keys) { $sel[($k -split '\.')[0].ToUpper()] = $Selection[$k] }
        $job.Selection = $sel
    }
    if ($Scheduled) {
        $job.Reboot      = $Config.Reboot
        $job.PowerGuard  = $script:DUPowerGuardScript
        $job.PowerWait   = Get-DUPowerWaitMinutes $Config
        $job.ResultShare = [string]$Config.Deployment.ResultShare
        $job.Schedule    = $Config.Deployment.Schedule
    }
    $job | ConvertTo-Json -Depth 6
}

# Live-Status vom Ziel (testbar): Status-Datei, Alter, Task-Zustand, aktive Installer, Download-Fortschritt, letzte Logzeile
$script:HeartbeatBlock = {
    param([string]$d)
    $o = [ordered]@{ Status = '0|startet …'; AgeSec = -1; Task = ''; Procs = ''; TiCpu = 0; DlPct = -1; DlMB = 0; DlTotalMB = 0; LastLog = ''; Reboot = $false }
    try {
        $f = Join-Path $d 'status.txt'
        if (Test-Path $f) { $i = Get-Item $f; $o.Status = ([string](Get-Content $f -Raw -ErrorAction SilentlyContinue)).Trim(); $o.AgeSec = [int]((Get-Date) - $i.LastWriteTime).TotalSeconds }
        $t = Get-ScheduledTask -TaskName 'DomainUpdate-Worker' -ErrorAction SilentlyContinue
        $o.Task = if ($t) { [string]$t.State } else { 'fehlt' }
        $names = 'TiWorker', 'TrustedInstaller', 'msiexec', 'wusa', 'winget', 'AppInstallerCLI', 'setup', 'MoUsoCoreWorker', 'dism', 'DismHost'
        $ps = @(Get-Process -Name $names -ErrorAction SilentlyContinue)
        $o.Procs = (@($ps | Group-Object ProcessName | ForEach-Object { if ($_.Count -gt 1) { "$($_.Name) x$($_.Count)" } else { $_.Name } }) -join ', ')
        $ti = @($ps | Where-Object ProcessName -eq 'TiWorker'); if ($ti) { $o.TiCpu = [int](($ti | Measure-Object CPU -Sum).Sum) }
        # Status einer früheren Lauf-Runde (Task läuft nicht mehr, Datei alt) nicht als aktuellen Stand anzeigen
        if ($o.Task -ne 'Running' -and $o.AgeSec -gt 60 -and $o.Status -notmatch 'abgebrochen') { $o.Status = '0|startet …' }
        $dl = Join-Path $d 'dl.txt'
        if ((Test-Path $dl) -and $o.Status -match 'Download') {
            $parts = @(([string](Get-Content $dl -Raw)).Trim() -split '\|')
            if ($parts[0] -eq 'job') {
                # ab Worker 3.7: echter Fortschritt des Download-Jobs (Prozent|Bytes|Gesamtbytes)
                $o.DlPct = [int]$parts[1]; $o.DlMB = [int]([double]$parts[2] / 1MB); $o.DlTotalMB = [int]([double]$parts[3] / 1MB)
            }
            else {
                $cur = (Get-ChildItem "$env:windir\SoftwareDistribution\Download" -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
                $got = [math]::Max(0, [double]$cur - [double]$parts[0])
                $size = if ($parts.Count -gt 1) { [double]$parts[1] } else { 0 }
                $o.DlMB = [int]($got / 1MB); $o.DlTotalMB = [int]($size / 1MB)
                # Gesamtgröße unbekannt (0) oder unplausibel (MaxDownloadSize kumulativer Updates, z. B. 90 GB) -> nur geladene MB
                $o.DlPct = if ($size -gt 0 -and $size -lt 20GB) { [int][math]::Min(99, $got * 100 / $size) } else { -2 }
            }
        }
        $lg = Join-Path $d 'worker.log'
        if (Test-Path $lg) { $o.LastLog = [string]@(Get-Content $lg -Tail 1 -ErrorAction SilentlyContinue)[0] }
        $o.Reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    } catch { }
    [pscustomobject]$o
}

function Get-DUStallHint {
    # Erklärung, warum sich der Status nicht ändert (testbar)
    param($Beat)
    if (-not $Beat) { return 'Ziel antwortet nicht auf die Statusabfrage (WinRM/Netz prüfen). Der Worker läuft dort ggf. weiter.' }
    if ($Beat.Task -and $Beat.Task -notin 'Running', '') { return "Worker-Task läuft nicht (Zustand $($Beat.Task)). Ergebnis kommt nicht mehr – Lauf abbrechen und worker.log prüfen." }
    if ($Beat.Procs -match 'msiexec|setup|wusa') { return "Ein anderer Installer läuft ($($Beat.Procs)). Windows wartet, bis er fertig ist." }
    if ($Beat.Status -match 'Download' -and $Beat.DlPct -ge 0) { return "Download steht bei $($Beat.DlPct) % ($($Beat.DlMB) von $($Beat.DlTotalMB) MB). Internetverbindung prüfen; Windows setzt den Download selbst fort." }
    if ($Beat.Status -match 'Download' -and $Beat.DlPct -eq -2) { return "Download läuft ($($Beat.DlMB) MB geladen)." }
    if ($Beat.Procs -match 'TiWorker|TrustedInstaller') { return "Windows installiert noch (TiWorker aktiv, CPU $($Beat.TiCpu) s). Große kumulative Updates brauchen oft 20–60 min." }
    if ($Beat.Reboot) { return 'Ein Neustart steht aus. Manche Updates installieren erst nach dem Neustart weiter.' }
    'Keine Installer-Aktivität erkennbar. Wenn das so bleibt: Lauf abbrechen, Rechner prüfen (worker.log).'
}

function Format-DUBeat {
    # Statuszeile für Log/GUI (testbar): "[pct%] Text | Download 45 % | aktiv: TiWorker | letzte Änderung vor 2 min"
    param($Beat)
    if (-not $Beat) { return '[0%] keine Antwort vom Ziel' }
    $pct, $txt = ([string]$Beat.Status) -split '\|', 2
    $parts = @("[$pct%] $txt")
    if ($Beat.DlPct -ge 0 -and $txt -notmatch 'Download \d+ %') { $parts += "Download $($Beat.DlPct) % ($($Beat.DlMB)/$($Beat.DlTotalMB) MB)" }
    elseif ($Beat.DlPct -eq -2) { $parts += "Download $($Beat.DlMB) MB geladen" }
    if ($Beat.Procs) { $parts += "aktiv: $($Beat.Procs)" }
    if ($Beat.AgeSec -ge 60) { $parts += ('letzte Änderung vor {0} min' -f [int]($Beat.AgeSec / 60)) }
    $parts -join ' | '
}

function Write-DUHeartbeat {
    param([string]$Name, $Beat, [datetime]$Start, [hashtable]$Last, [int]$StallMinutes = 10)
    $mins = [int]((Get-Date) - $Start).TotalMinutes
    $line = Format-DUBeat $Beat
    $key = if ($Beat) { "$($Beat.Status)|$($Beat.DlPct)|$($Beat.Procs)" } else { 'none' }
    # bei Änderung sofort, sonst jede Minute (Lebenszeichen)
    $due = -not $Last.ContainsKey("t$Name") -or ((Get-Date) - $Last["t$Name"]).TotalSeconds -ge 60
    if ($Last[$Name] -ne $key -or $due) {
        $Last[$Name] = $key; $Last["t$Name"] = Get-Date
        Write-DULog ("{0} : läuft seit {1} min - {2}" -f $Name, $mins, $line)
    }
    $age = if ($Beat -and $Beat.AgeSec -ge 0) { $Beat.AgeSec } else { ((Get-Date) - $Start).TotalSeconds }
    if (-not $Beat -or $age -ge $StallMinutes * 60) {
        $warnKey = "$Name|$([int]($age / ($StallMinutes * 60)))"
        if (-not $script:DUStallWarned) { $script:DUStallWarned = @{} }
        if (-not $script:DUStallWarned.ContainsKey($warnKey)) {
            $script:DUStallWarned[$warnKey] = $true
            Write-DULog ("{0} : Hinweis | seit {1} min keine Änderung – {2}" -f $Name, [int]($age / 60), (Get-DUStallHint $Beat)) 'WARN'
        }
    }
}

function Invoke-DUBitsDownload {
    # BITS-Download mit Fortschritt im Log (alle 15 s), Rückfall: Fehler werfen -> Aufrufer lädt direkt
    param([string]$Source, [string]$Destination, [string]$Label)
    $j = Start-BitsTransfer -Source $Source -Destination $Destination -Asynchronous -ErrorAction Stop
    $last = Get-Date
    try {
        while ($j.JobState -in 'Queued', 'Connecting', 'Transferring', 'TransientError') {
            Start-Sleep -Seconds 2
            if (((Get-Date) - $last).TotalSeconds -ge 15) {
                $last = Get-Date
                $tot = [double]$j.BytesTotal; $got = [double]$j.BytesTransferred
                $p = if ($tot -gt 0 -and $tot -lt [double]::MaxValue / 2) { '{0:N0} % ({1:N0}/{2:N0} MB)' -f ($got * 100 / $tot), ($got / 1MB), ($tot / 1MB) } else { '{0:N0} MB' -f ($got / 1MB) }
                Write-DULog "Server-Cache: $Label – $p$(if ($j.JobState -eq 'TransientError') { ' (Verbindung wird erneut versucht)' })"
            }
        }
        if ($j.JobState -eq 'Transferred') { Complete-BitsTransfer -BitsJob $j; return }
        $err = "$($j.ErrorDescription)".Trim(); Remove-BitsTransfer -BitsJob $j -ErrorAction SilentlyContinue
        throw "BITS: $($j.JobState) $err"
    }
    catch { try { if ($j.JobState -notin 'Transferred', 'Acknowledged') { Remove-BitsTransfer -BitsJob $j -ErrorAction SilentlyContinue } } catch { }; throw }
}

function Stop-DUWorkerRun {
    <#
    .SYNOPSIS  Bricht einen laufenden Worker auf Zielrechnern ab (geplanten Task DomainUpdate-Worker beenden).
               Eine bereits laufende Windows-Update-Installation führt Windows selbst sicher zu Ende oder rollt sie zurück.
    .EXAMPLE   Stop-DUWorkerRun -ComputerName PC01 -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$ComputerName, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), 'Worker-Lauf abbrechen')) { return }
    $sb = {
        param($d)
        try { Set-Content -Path (Join-Path $d 'cancel.txt') -Value (Get-Date -Format s) -ErrorAction SilentlyContinue } catch { }
        $t = Get-ScheduledTask -TaskName 'DomainUpdate-Worker' -ErrorAction SilentlyContinue
        $was = if ($t) { [string]$t.State } else { 'fehlt' }
        if ($t -and $t.State -eq 'Running') { Stop-ScheduledTask -TaskName 'DomainUpdate-Worker' -ErrorAction SilentlyContinue }
        Get-Process -Name winget -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        try { Set-Content -Path (Join-Path $d 'status.txt') -Value '0|abgebrochen' -ErrorAction SilentlyContinue } catch { }
        "Task war $was"
    }
    foreach ($r in @(Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $sb -ArgumentList $cfg.Execution.WorkDir -Credential $Credential)) {
        $msg = if ($r.Ok) { "Worker abgebrochen ($($r.Data))" } else { "Abbruch fehlgeschlagen: $($r.Error)" }
        Write-DULog "$($r.ComputerName) : $msg" $(if ($r.Ok) { 'WARN' } else { 'ERROR' })
        [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = $r.Ok; Message = $msg }
    }
}

function Invoke-DomainUpdate {
    <#
    .SYNOPSIS
        Verteilt Windows- und Third-Party-Updates per Push auf Domänen-Arbeitsstationen.
    .PARAMETER ConfigPath
        Pfad zur Konfiguration (psd1). Standard: Config\DomainUpdate.config.psd1 im Modul.
    .PARAMETER ComputerName
        Explizite Zielrechner (überschreibt die AD-Abfrage).
    .PARAMETER SearchBase
        OU für die AD-Abfrage (überschreibt die Konfiguration).
    .PARAMETER Local
        Standalone: nur diesen Computer aktualisieren (kein AD, kein WinRM nötig, Adminrechte erforderlich).
        Lokale Namen in -ComputerName (localhost, eigener Name) werden automatisch lokal ausgeführt.
    .PARAMETER ScanOnly
        Nur prüfen und berichten, nichts installieren, kein Neustart.
    .PARAMETER RebootMode
        None | IfRequired | Force (überschreibt die Konfiguration).
    .PARAMETER IncludeDrivers
        Treiber aus Windows Update einbeziehen (überschreibt WindowsUpdate.IncludeDrivers der Konfiguration).
    .PARAMETER Selection
        Nur ausgewählte Updates/Pakete installieren. Hashtable je Computer:
        @{ 'PC001' = @{ WindowsUpdate = @('<Update-Titel>'); Winget = @('7zip.7zip'); Chocolatey = @() } }
        Ohne -ComputerName werden genau die Computer aus der Auswahl bearbeitet.
    .EXAMPLE
        Invoke-DomainUpdate -SearchBase 'OU=Pilot,OU=Clients,DC=firma,DC=local' -ScanOnly
    .EXAMPLE
        Invoke-DomainUpdate -ComputerName PC001,PC002 -RebootMode None
    .PARAMETER InstallIds
        Nur diese winget-Pakete installieren bzw. aktualisieren (Software-Verteilung), ohne Windows Updates und ohne Neustart.
    .EXAMPLE
        Invoke-DomainUpdate -Local -ScanOnly
    .EXAMPLE
        Invoke-DomainUpdate -ComputerName WSCLIENT -InstallIds 7zip.7zip, Mozilla.Firefox
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$ConfigPath,
        [string[]]$ComputerName,
        [string]$SearchBase,
        [switch]$Local,
        [switch]$ScanOnly,
        [ValidateSet('None', 'IfRequired', 'Force')][string]$RebootMode,
        [switch]$SkipWindowsUpdate,
        [switch]$SkipWinget,
        [switch]$IncludeDrivers,
        [hashtable]$Selection,
        [switch]$RebootServers,
        $RebootAt,
        [switch]$IgnoreBusy,
        [switch]$WakeOnLan,
        [string]$RunLabel,
        [switch]$NoCache,
        [switch]$Internal,
        [string[]]$InstallIds,
        [pscredential]$Credential,
        [switch]$PassThru
    )

    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if ($RebootMode)        { $cfg.Reboot.Mode = $RebootMode }
    if ($SkipWindowsUpdate) { $cfg.WindowsUpdate.Enabled = $false }
    if ($SkipWinget)        { $cfg.Winget.Enabled = $false }
    if ($IncludeDrivers)    { $cfg.WindowsUpdate.IncludeDrivers = $true }   # Treiber aus Windows Update mit anbieten/installieren
    if ($RebootServers)     { $cfg.Reboot.Servers = $true }
    if ($RebootAt)          { $cfg.Reboot.At = $RebootAt }
    if ($NoCache -or $Local) { $cfg.Cache.Enabled = $false }   # Standalone: kein Server-Cache
    if ($InstallIds) {
        # Software gezielt installieren/aktualisieren: nur diese winget-Pakete, keine Windows Updates, kein Neustart (außer -RebootMode)
        $InstallIds = @($InstallIds | Where-Object { $_ } | Sort-Object -Unique)
        $cfg.WindowsUpdate.Enabled = $false; $cfg.Chocolatey.Enabled = $false; $cfg.Winget.Enabled = $true
        $cfg.Winget.InstallIds = $InstallIds; $cfg.Winget.IncludeIds = $InstallIds
        $cfg.Winget.ExcludeIds = @($cfg.Winget.ExcludeIds | Where-Object { $p = $_; -not ($InstallIds | Where-Object { $_ -like $p }) })
        if (-not $RebootMode) { $cfg.Reboot.Mode = 'None' }
    }
    $rebootWhen = $null
    if ($cfg.Reboot.At) { $rebootWhen = ConvertTo-DURebootTime $cfg.Reboot.At }

    $runId   = Get-Date -Format 'yyyyMMdd-HHmmss'
    $outDir  = Join-Path $cfg.Reporting.OutputPath $runId
    if (-not $Internal) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        $script:LogFile = Join-Path $outDir 'DomainUpdate.log'
    }

    # --- Ziele ermitteln ---------------------------------------------------------
    if ($Local) {
        $targets = @($env:COMPUTERNAME)
    }
    elseif ($Selection -and -not $ComputerName) {
        $targets = @($Selection.Keys)
    }
    elseif ($ComputerName) {
        $targets = $ComputerName
    }
    else {
        $t = $cfg.Targets
        $sb = if ($SearchBase) { $SearchBase } else { $t.SearchBase }
        $targets = @(Get-DUTargetComputer -SearchBase $sb -LdapFilter $t.LdapFilter -Type $(if ($t.Type) { $t.Type } elseif ($t.ExcludeServers -eq $false) { 'All' } else { 'Workstations' }) `
                        -MaxLastLogonDays $t.MaxLastLogonDays -ExcludeComputers $t.ExcludeComputers).DNSHostName
    }
    $targets = @($targets | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $targets) { Write-DULog 'Keine Zielrechner gefunden.' 'WARN'; return }

    if (-not $ScanOnly -and -not $PSCmdlet.ShouldProcess("$($targets.Count) Clients", 'Updates installieren')) {
        $ScanOnly = $true
    }
    $mode = if ($ScanOnly) { 'SCAN' } else { 'INSTALL' }
    Write-DULog ("Lauf $runId gestartet: $($targets.Count) Ziele, Modus $mode, Neustart $($cfg.Reboot.Mode)" + $(if ($rebootWhen) { " geplant für $($rebootWhen.ToString('dd.MM.yyyy HH:mm'))" } else { '' }))

    # --- Erreichbarkeit -----------------------------------------------------------
    $localTargets  = @($targets | Where-Object { Test-DUIsLocal $_ })
    $remoteTargets = @($targets | Where-Object { -not (Test-DUIsLocal $_) })
    $remoteOnline = @(); $offline = @(); $reason = @{}; $woken = @()
    if ($remoteTargets) {
        $reach = @(Test-DUReachability -ComputerName $remoteTargets -Port $cfg.Execution.WinRMPort)
        $remoteOnline = @($reach | Where-Object Reachable | ForEach-Object ComputerName)
        $offline      = @($reach | Where-Object { -not $_.Reachable } | ForEach-Object ComputerName)
        Write-DULog "Remote erreichbar: $($remoteOnline.Count), nicht erreichbar: $($offline.Count)"
        # Ausgeschaltete Computer per Wake-on-LAN wecken und warten
        if ($offline -and ($WakeOnLan -or $cfg.WakeOnLan.Enabled)) {
            Send-DUWakeOnLan -ComputerName $offline -Config $cfg
            $wait = if ($cfg.WakeOnLan.WaitSeconds) { [int]$cfg.WakeOnLan.WaitSeconds } else { 180 }
            Write-DULog "Warte bis zu $wait s, bis die geweckten Computer erreichbar sind ..."
            $until = (Get-Date).AddSeconds($wait)
            $before = $offline
            while ($offline -and (Get-Date) -lt $until) {
                Start-Sleep -Seconds 15
                $re = @(Test-DUReachability -ComputerName $offline -Port $cfg.Execution.WinRMPort)
                $up = @($re | Where-Object Reachable | ForEach-Object ComputerName)
                if ($up) { $remoteOnline += $up; Write-DULog "Aufgewacht: $($up -join ', ')" 'OK' }
                $offline = @($re | Where-Object { -not $_.Reachable } | ForEach-Object ComputerName)
                $reach = @($reach | Where-Object { $offline -notcontains $_.ComputerName -and $up -notcontains $_.ComputerName }) + $re
            }
            $woken = @($before | Where-Object { $offline -notcontains $_ })
        }
        foreach ($x in $reach) { if (-not $x.Reachable) { $reason[$x.ComputerName] = $x.Reason } }
    }
    if ($localTargets) { Write-DULog "Lokaler Computer ($($localTargets -join ', ')) wird standalone bearbeitet." }
    $online = @($localTargets) + @($remoteOnline)

    # --- Läuft dort gerade eine Installation? Erst warten, nur wer dann noch beschäftigt ist, wird ausgelassen ---
    $busyRows = @{}
    if (-not $ScanOnly -and -not $IgnoreBusy -and $cfg.Execution.SkipIfBusy -ne $false -and $online) {
        Write-DULog "Prüfe, ob auf den Zielen gerade eine Installation läuft ..."
        $waitMin = if ($null -ne $cfg.Execution.BusyWaitMinutes) { [int]$cfg.Execution.BusyWaitMinutes } else { 5 }
        $until = (Get-Date).AddMinutes($waitMin)
        $check = $online; $first = $true
        while ($check) {
            $busyRows = @{}
            foreach ($a in @(Get-DUInstallActivity -ComputerName $check -Credential $Credential -Quiet)) {
                if ($a.Busy) { $busyRows[($a.ComputerName -split '\.')[0].ToUpper()] = $a.Reasons }
            }
            if (-not $busyRows.Count -or (Get-Date) -ge $until) { break }
            if ($first) { Write-DULog ("Installation läuft gerade auf: {0} - warte bis zu {1} min und prüfe alle 30 s erneut ..." -f (($busyRows.GetEnumerator() | ForEach-Object { "$($_.Key) ($($_.Value -join ', '))" }) -join '; '), $waitMin) 'WARN'; $first = $false }
            Start-Sleep -Seconds 30
            $check = @($check | Where-Object { $busyRows.ContainsKey(($_ -split '\.')[0].ToUpper()) })
        }
        if ($busyRows.Count) {
            $isBusy = { param($n) $busyRows.ContainsKey(($n -split '\.')[0].ToUpper()) }
            $localTargets  = @($localTargets  | Where-Object { -not (& $isBusy $_) })
            $remoteOnline  = @($remoteOnline  | Where-Object { -not (& $isBusy $_) })
            $busyTargets   = @($online | Where-Object { & $isBusy $_ })
            $online = @($localTargets) + @($remoteOnline)
            foreach ($b in $busyTargets) { Write-DULog "$b : Busy - nach $waitMin min immer noch beschäftigt ($($busyRows[($b -split '\.')[0].ToUpper()] -join ', ')), wird ausgelassen. Später erneut starten oder 'Trotzdem installieren'." 'WARN' }
        }
        elseif (-not $first) { Write-DULog 'Alle Ziele sind jetzt frei, Installation startet.' 'OK' }
    }

    # --- Server-Cache vorab füllen: kurzer Scan, dann lädt der Server alles Benötigte einmal herunter ---
    if (-not $ScanOnly -and -not $Internal -and $cfg.Cache.Enabled -and $cfg.Cache.PrefetchBeforeInstall -ne $false -and $online) {
        Write-DULog "Server-Cache: Scan vorab, damit der Server die Updates einmal zentral lädt ..."
        $pre = @{ ComputerName = $online; ConfigPath = $cfg._ConfigPath; ScanOnly = $true; Internal = $true; PassThru = $true; IgnoreBusy = $true; Confirm = $false }
        foreach ($k in 'SkipWindowsUpdate', 'SkipWinget', 'IncludeDrivers') { if ((Get-Variable $k -ValueOnly)) { $pre[$k] = $true } }
        if ($Selection) { $pre.Selection = $Selection }
        if ($InstallIds) { $pre.InstallIds = $InstallIds }
        if ($Credential) { $pre.Credential = $Credential }
        try {
            $preRows = @(Invoke-DomainUpdate @pre)
            Sync-DUCache -Details @($preRows | ForEach-Object { $_.Items }) -Config $cfg
        }
        catch { Write-DULog "Server-Cache vorab fehlgeschlagen: $($_.Exception.Message) - Clients laden selbst." 'WARN' }
    }

    # --- Job-Definition für die Clients ------------------------------------------
    $jobJson    = New-DUJobJson -Config $cfg -ScanOnly ([bool]$ScanOnly) -Selection $Selection
    if ($Selection) { Write-DULog "Installiere nur die Auswahl ($(@($Selection.Keys).Count) Computer)." }
    $workerText = Get-DUWorkerText
    # ab v5.8: installierte Worker bei jedem Scan/Update mitziehen und das Client-Paket auf der Freigabe aktuell halten
    $instText = ''; $schedJson = ''
    if ($cfg.Deployment.AutoUpgradeWorker -ne $false -and -not (Test-DULokal) -and -not $Internal) {
        $instText = Get-DUInstallerText
        $schedJson = New-DUJobJson -Config $cfg -ScanOnly ($cfg.Deployment.Schedule.Mode -eq 'Scan') -Scheduled
        Update-DUWorkerPackageIfStale -Config $cfg -ScheduledJobJson $schedJson
    }

    # --- Parallele Ausführung -----------------------------------------------------
    $raw = @{}
    foreach ($lt in $localTargets) {
        if (-not (Test-DUIsAdmin)) {
            $raw[$lt] = [pscustomobject]@{ Ok = $false; Json = $null; Error = 'Für den lokalen Lauf als Administrator starten.' }
            continue
        }
        Write-DULog "Starte Worker lokal auf $lt ..."
        # Als Hintergrundjob, damit der Fortschritt alle 10 s gemeldet werden kann
        $lj = Start-Job -ScriptBlock $script:RemoteBlock -ArgumentList $workerText, $jobJson, $cfg.Execution.WorkDir, ([int]$cfg.Execution.TimeoutMinutes), $instText, $schedJson
        $t0 = Get-Date; $lastL = @{}; $lb = [datetime]::MinValue; $script:DUStallWarned = @{}
        $stallL = if ($cfg.Execution.StallMinutes) { [int]$cfg.Execution.StallMinutes } else { 10 }
        while ($lj.State -eq 'Running' -or $lj.State -eq 'NotStarted') {
            Start-Sleep -Seconds 2
            if (((Get-Date) - $lb).TotalSeconds -lt 10) { continue }
            $lb = Get-Date
            $beat = try { & $script:HeartbeatBlock $cfg.Execution.WorkDir } catch { $null }
            Write-DUHeartbeat -Name $lt -Beat $beat -Start $t0 -Last $lastL -StallMinutes $stallL
        }
        $lr = Receive-Job $lj -ErrorAction SilentlyContinue | Where-Object { $_ -and $_.PSObject.Properties['Ok'] } | Select-Object -First 1
        Remove-Job $lj -Force -ErrorAction SilentlyContinue
        $raw[$lt] = if ($lr) { [pscustomobject]@{ Ok = $lr.Ok; Json = $lr.Json; Error = $lr.Error; WorkerUpgrade = $lr.WorkerUpgrade } } else { [pscustomobject]@{ Ok = $false; Json = $null; Error = 'Lokaler Lauf ohne Ergebnis' } }
        Write-DULog "$lt : Worker $(if ($raw[$lt].Ok) { 'fertig' } else { 'Fehler: ' + $raw[$lt].Error })"
    }
    if ($remoteOnline) {
        $icm = @{
            ComputerName  = $remoteOnline
            ScriptBlock   = $script:RemoteBlock
            ArgumentList  = $workerText, $jobJson, $cfg.Execution.WorkDir, [int]$cfg.Execution.TimeoutMinutes, $instText, $schedJson
            ThrottleLimit = $cfg.Execution.ThrottleLimit
            SessionOption = New-PSSessionOption -IdleTimeout ([int](($cfg.Execution.TimeoutMinutes + 15) * 60000)) -OperationTimeout 0
            AsJob         = $true
        }
        if ($Credential) { $icm.Credential = $Credential }
        Write-DULog "Starte Worker auf $($remoteOnline.Count) Clients (parallel: $($cfg.Execution.ThrottleLimit)) ..."
        $rjob = @(Invoke-DUCommand $icm)
        $done = @{}
        $lastStatus = @{}
        $t0 = Get-Date; $lastBeat = Get-Date
        $wd = $cfg.Execution.WorkDir
        $stallMin = if ($cfg.Execution.StallMinutes) { [int]$cfg.Execution.StallMinutes } else { 10 }
        $script:DUStallWarned = @{}
        while ($true) {
            foreach ($cj in $rjob.ChildJobs) {
                $n = $cj.Location
                if ($done.ContainsKey($n) -or $cj.State -notin 'Completed', 'Failed', 'Stopped') { continue }
                $je = $null
                $out = @(Receive-Job $cj -ErrorAction SilentlyContinue -ErrorVariable je)
                $r = $out | Where-Object { $_ -and $_.PSObject.Properties['Ok'] } | Select-Object -First 1
                if (-not $r) {
                    $msg = if ($je) { $je[0].Exception.Message } elseif ($cj.JobStateInfo.Reason) { $cj.JobStateInfo.Reason.Message } else { 'Keine Antwort' }
                    $r = [pscustomobject]@{ Ok = $false; Json = $null; Error = $msg }
                }
                $raw[$n] = $r
                $done[$n] = $true
                $st = if ($r.Ok) { 'fertig' } else { "Fehler: $($r.Error)" }
                Write-DULog ("{0} : Worker {1} ({2}/{3}, {4:N0} min)" -f $n, $st, $done.Count, $remoteOnline.Count, ((Get-Date) - $t0).TotalMinutes)
                # Einzelergebnisse sofort melden (GUI aktualisiert damit Tab 2)
                if ($r.Ok -and -not $ScanOnly) {
                    try {
                        $d = $r.Json | ConvertFrom-Json
                        foreach ($u in @($d.WindowsUpdate.Updates)) { if ($u -and $u.Action -eq 'Install') { Write-DULog "$n : Ergebnis | WindowsUpdate | $($u.Title) | $($u.Result)" } }
                        foreach ($pk in @($d.Winget.Packages) + @($d.Chocolatey.Packages)) { if ($pk -and $pk.Action -in 'Upgrade', 'Install') { Write-DULog "$n : Ergebnis | Paket | $($pk.Id) | $($pk.Result)" } }
                    } catch { }
                }
            }
            if ($done.Count -ge @($rjob.ChildJobs).Count) { break }

            # Live-Status: alle 10 s den aktuellen Schritt der noch laufenden Clients abfragen
            if (((Get-Date) - $lastBeat).TotalSeconds -ge 10) {
                $lastBeat = Get-Date
                $pendingNames = @($rjob.ChildJobs | Where-Object { -not $done.ContainsKey($_.Location) } | ForEach-Object Location)
                $hb = @{ ComputerName = $pendingNames; ErrorAction = 'SilentlyContinue'
                         SessionOption = (New-PSSessionOption -OpenTimeout 10000 -OperationTimeout 30000)
                         ScriptBlock = $script:HeartbeatBlock; ArgumentList = $wd }
                if ($Credential) { $hb.Credential = $Credential }
                $beats = @{}
                foreach ($o in @(Invoke-DUCommand $hb)) { if ($o -and $o.PSComputerName) { $beats[$o.PSComputerName] = $o } }
                if (-not $lastStatus) { $lastStatus = @{} }
                if (-not $script:DUStallWarned) { $script:DUStallWarned = @{} }
                foreach ($pn in $pendingNames) {
                    Write-DUHeartbeat -Name $pn -Beat $beats[$pn] -Start $t0 -Last $lastStatus -StallMinutes $stallMin
                }
            }
            Start-Sleep -Seconds 3
        }
        Remove-Job $rjob -Force -ErrorAction SilentlyContinue
    }

    # --- installierte Worker: Ergebnis der Aktualisierung melden ---------------------
    foreach ($k in @($raw.Keys)) {
        $u = $raw[$k].WorkerUpgrade; if (-not $u) { continue }
        switch ([string]$u.Action) {
            'UpToDate' { }
            'Failed'   { Write-DULog "$k : Installierter Worker konnte nicht aktualisiert werden: $($u.Error)" 'WARN' }
            default    { Write-DULog "$k : Installierter Worker $(if ($u.PreviousVersion -and $u.PreviousVersion -ne $u.Version) { "von v$($u.PreviousVersion) auf v$($u.Version) aktualisiert" } else { "v$($u.Version) aufgefrischt (Einstellungen/Task)" })$(if (@($u.Steps).Count) { ' - ' + (@($u.Steps) -join '; ') })" 'OK' }
        }
    }

    # --- Ergebnisse aufbereiten ---------------------------------------------------
    $summary = New-Object System.Collections.Generic.List[object]
    $details = New-Object System.Collections.Generic.List[object]
    $inventory = New-Object System.Collections.Generic.List[object]

    foreach ($c in @($targets | Where-Object { $busyRows.Count -and $busyRows.ContainsKey(($_ -split '\.')[0].ToUpper()) })) {
        $summary.Add([pscustomobject]@{ ComputerName = $c; Status = 'Busy'; Error = "Installation lief noch: $(@($busyRows[($c -split '\.')[0].ToUpper()]) -join ', ')" })
    }
    foreach ($c in $offline) {
        $summary.Add([pscustomobject]@{ ComputerName = $c; Status = 'Unreachable'; Error = $reason[$c] })
        Write-DULog "$c : nicht erreichbar - $($reason[$c])" 'WARN'
    }

    foreach ($c in $online) {
        $r = $raw[$c]
        if (-not $r -or -not $r.Ok) {
            $msg = if ($r) { $r.Error } else { 'Keine Antwort' }
            $summary.Add([pscustomobject]@{ ComputerName = $c; Status = 'Failed'; Error = $msg })
            Write-DULog "$c : FEHLER $msg" 'ERROR'
            continue
        }
        $row = Add-DUResultRow -ComputerName $c -Json $r.Json -Summary $summary -Details $details -Inventory $inventory
        $status = $row.Status
        try { $nics = ($r.Json | ConvertFrom-Json).Nics; if ($nics) { Save-DUMacAddress -Config $cfg -ComputerName $c -Nics $nics } } catch { }

        $lvl = @{ Success = 'OK'; Partial = 'WARN'; Failed = 'ERROR' }[$status]
        Write-DULog ("{0} : {1} | WU {2}/{3} | winget {4}/{5} (+{6} neu) | Reboot {7}" -f $c, $status,
            $row.WU_Installed, $row.WU_Found, $row.Winget_Upgraded, $row.Winget_Found, $row.Winget_Installed, $row.RebootRequired) $lvl
    }

    # --- Priorisierung nach Schwachstellen (KEV/EPSS) ------------------------------
    if ($cfg.Vulnerability.Enabled -and $details.Count -and -not $Internal) {
        try { Add-DUVulnPriority -Details $details -Config $cfg } catch { Write-DULog "Priorisierung fehlgeschlagen: $($_.Exception.Message)" 'WARN' }
    }

    # --- Neustart-Steuerung -------------------------------------------------------
    if (-not $ScanOnly -and $cfg.Reboot.Mode -ne 'None') {
        $delaySec = [int]$cfg.Reboot.DelayMinutes * 60
        $msg = $cfg.Reboot.Message -f $cfg.Reboot.DelayMinutes
        foreach ($row in $summary | Where-Object { $_.Status -in 'Success', 'Partial' }) {
            $need = ($cfg.Reboot.Mode -eq 'Force') -or $row.RebootRequired
            if (-not $need) { $row.RebootAction = 'NotNeeded'; continue }
            if ($row.OS -like '*Server*' -and -not $cfg.Reboot.Servers) { $row.RebootAction = 'Skipped (Server: bitte manuell neu starten)'; continue }
            if ($woken -contains $row.ComputerName -and $cfg.WakeOnLan.ShutdownAfter -and -not $row.LoggedOnUser) {
                # per WoL geweckt und niemand angemeldet: herunterfahren statt neu starten (Updates werden dabei abgeschlossen)
                $r = @(Start-DUGuardedPower -ComputerName $row.ComputerName -Mode Shutdown -WarnMinutes 5 -Message 'DomainUpdate: Updates installiert, Computer wird in {0} Minuten heruntergefahren.' `
                        -MaxWaitMinutes (Get-DUPowerWaitMinutes $cfg) -WorkDir $cfg.Execution.WorkDir -Source 'nach Updates, WoL' -Credential $Credential)[0]
                $row.RebootAction = if ($r.Ok -and $r.Data.Busy) { "Herunterfahren wartet auf Installation ($($r.Data.Busy))" } elseif ($r.Ok) { 'Herunterfahren (+5 min, war per WoL geweckt)' } else { "Failed: $($r.Error)" }
                Write-DULog "$($row.ComputerName) : Neustart $($row.RebootAction)"
                continue
            }
            if ($rebootWhen) {
                # Zeitgesteuert: Aufgabe auf dem Ziel, prüft zur geplanten Zeit selbst, ob der Neustart noch nötig ist
                $r = @(Invoke-DUOnTargets -ComputerName $row.ComputerName -ScriptBlock $script:RebootSetBlock -Credential $Credential `
                        -ArgumentList $rebootWhen.ToString('yyyy-MM-ddTHH:mm'), ([int]$cfg.Reboot.DelayMinutes), ([string]$cfg.Reboot.Message), ($cfg.Reboot.Mode -ne 'Force'), $cfg.Execution.WorkDir, 'Once', @(), 'Restart', $script:DUPowerGuardScript, (Get-DUPowerWaitMinutes $cfg))[0]
                $row.RebootAction = if ($r.Ok) { "Geplant $($r.Data.At)" } else { "Failed: $($r.Error)" }
                Write-DULog "$($row.ComputerName) : Neustart $($row.RebootAction)"
                continue
            }
            if ($cfg.Reboot.SkipIfUserLoggedOn -and $row.LoggedOnUser) { $row.RebootAction = "Skipped (User $($row.LoggedOnUser))"; continue }
            try {
                # über das Schutzskript: wartet, solange noch eine Installation läuft, und überwacht die Vorwarnzeit
                $r = @(Start-DUGuardedPower -ComputerName $row.ComputerName -Mode Restart -WarnMinutes ([int]$cfg.Reboot.DelayMinutes) -Message ([string]$cfg.Reboot.Message) `
                        -MaxWaitMinutes (Get-DUPowerWaitMinutes $cfg) -WorkDir $cfg.Execution.WorkDir -Source 'nach Updates' -Credential $Credential)[0]
                $row.RebootAction = if (-not $r.Ok) { "Failed: $($r.Error)" }
                                    elseif ($r.Data.Busy) { "Wartet auf Installation ($($r.Data.Busy)), dann +$($cfg.Reboot.DelayMinutes) min" }
                                    else { "Scheduled (+$($cfg.Reboot.DelayMinutes) min)" }
            }
            catch { $row.RebootAction = "Failed: $($_.Exception.Message)" }
            Write-DULog "$($row.ComputerName) : Neustart $($row.RebootAction)"
        }
    }

    if ($Internal) {
        foreach ($row in $summary) { $n = $row.ComputerName; $row | Add-Member -NotePropertyName Items -NotePropertyValue @($details | Where-Object { $_.ComputerName -eq $n }) -Force; $row }
        return
    }
    # Nach einem Scan: Server-Cache füllen, damit die anschließende Installation vom Server zieht
    if ($ScanOnly -and $cfg.Cache.Enabled -and $cfg.Cache.PrefetchAfterScan -ne $false -and $details.Count) {
        try { Sync-DUCache -Details $details -Config $cfg } catch { Write-DULog "Server-Cache: $($_.Exception.Message)" 'WARN' }
    }

    # --- Reports -----------------------------------------------------------------
    $title = "DomainUpdate $(if ($RunLabel) { "$RunLabel " })$runId ($mode)"
    Export-DUReport -Summary $summary -Details $details -Inventory $inventory -OutputPath $outDir `
        -Title $title -Config $cfg | Out-Null
    try { Add-DUComplianceSnapshot -Summary $summary -Details $details -Config $cfg -ScanOnly ([bool]$ScanOnly) } catch { Write-DULog "Compliance-Verlauf: $($_.Exception.Message)" 'WARN' }
    if ($cfg.Notify.Enabled -and (-not $ScanOnly -or $cfg.Notify.IncludeScans)) {
        Send-DUNotification -Summary $summary -Details $details -Title $title -ReportPath (Join-Path $outDir 'Report.html') -Config $cfg
    }

    $cnt = $summary | Group-Object Status | ForEach-Object { "$($_.Name)=$($_.Count)" }
    Write-DULog "Fertig: $($cnt -join ', '). Reports: $outDir" 'OK'

    # Alte Report-Ordner aufräumen
    if ($cfg.Reporting.KeepDays -gt 0) {
        Get-ChildItem $cfg.Reporting.OutputPath -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d{8}-\d{6}$' -and $_.LastWriteTime -lt (Get-Date).AddDays(-$cfg.Reporting.KeepDays) } |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($PassThru) {
        foreach ($row in $summary) {
            $n = $row.ComputerName
            $items = @($details | Where-Object { $_.ComputerName -eq $n })
            $row | Add-Member -NotePropertyName Items -NotePropertyValue $items -Force
            $row
        }
    }
}

function Get-DUSoftwareStatus {
    # Fasst Detailzeilen je Software/KB zusammen: auf wie vielen Rechnern ausstehend/installiert/fehlgeschlagen
    param([object[]]$Details)
    $groups = @($Details | Where-Object { $_ -and $_.Action -notlike 'Skipped*' -and $_.Action -ne 'NotSelected' } |
        Group-Object { '{0}|{1}' -f $_.Type, $(if ($_.Type -eq 'WindowsUpdate') { $_.Name } else { $_.Id }) })
    foreach ($g in $groups) {
        $f = $g.Group[0]
        $cls = foreach ($d in $g.Group) {
            $st = if ($d.Action -in 'Available', 'Missing') { 'Pending' }
                  elseif ([string]$d.Result -match '^(Succeeded|Success|OK|Erfolg|SucceededWithErrors)') { 'Installed' }
                  elseif ($d.Result) { 'Failed' } else { 'Pending' }
            [pscustomobject]@{ C = ($d.ComputerName -split '\.')[0]; S = $st }
        }
        $on = { param($s) (@($cls | Where-Object S -eq $s | ForEach-Object C | Sort-Object -Unique) -join ', ') }
        [pscustomobject]@{
            Type = $f.Type; Name = $f.Name; Id = $f.Id
            Computers   = @($cls | ForEach-Object C | Sort-Object -Unique).Count
            Pending     = @($cls | Where-Object S -eq 'Pending').Count
            Installed   = @($cls | Where-Object S -eq 'Installed').Count
            Failed      = @($cls | Where-Object S -eq 'Failed').Count
            PendingOn = & $on 'Pending'; InstalledOn = & $on 'Installed'; FailedOn = & $on 'Failed'
        }
    }
}

function Export-DUReport {
    <#
    .SYNOPSIS  Schreibt Summary/Details/Inventar als CSV und einen HTML-Report; optional Mailversand.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Summary,
        [object[]]$Details = @(),
        [object[]]$Inventory = @(),
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$Title = 'DomainUpdate Report',
        [hashtable]$Config
    )
    $csv = @{ NoTypeInformation = $true; Delimiter = ';'; Encoding = 'UTF8' }
    $Summary   | Export-Csv -Path (Join-Path $OutputPath 'Summary.csv') @csv
    if ($Details)   { $Details   | Export-Csv -Path (Join-Path $OutputPath 'Details.csv') @csv }
    if ($Inventory) { $Inventory | Export-Csv -Path (Join-Path $OutputPath 'Inventory.csv') @csv }

    $e = ${function:ConvertTo-DUHtmlEncoded}
    $groups = $Summary | Group-Object Status
    $count = { param($s) [int](($groups | Where-Object Name -eq $s).Count) }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(@"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>$(& $e $Title)</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}
h1{font-size:20px} h2{font-size:16px;margin-top:28px}
.cards{display:flex;gap:12px;margin:12px 0}
.card{padding:10px 16px;border-radius:6px;background:#f3f3f3;min-width:110px}
.card b{display:block;font-size:22px}
table{border-collapse:collapse;width:100%;font-size:12px}
th,td{border:1px solid #ddd;padding:4px 6px;text-align:left;vertical-align:top}
th{background:#2b579a;color:#fff;position:sticky;top:0}
tr.Success td:nth-child(2){background:#dff0d8} tr.Partial td:nth-child(2){background:#fcf8e3}
tr.Failed td:nth-child(2){background:#f2dede} tr.Unreachable td:nth-child(2){background:#e7e7e7} tr.Stale td:nth-child(2){background:#fde0c5} tr.Busy td:nth-child(2){background:#ffe0b2}
</style></head><body>
<h1>$(& $e $Title)</h1>
<p>Erstellt: $(Get-Date -Format 'dd.MM.yyyy HH:mm') auf $(& $e $env:COMPUTERNAME)</p>
<div class="cards">
<div class="card">Gesamt<b>$($Summary.Count)</b></div>
<div class="card">Erfolgreich<b>$(& $count 'Success')</b></div>
<div class="card">Teilweise<b>$(& $count 'Partial')</b></div>
<div class="card">Fehler<b>$(& $count 'Failed')</b></div>
<div class="card">Offline<b>$(& $count 'Unreachable')</b></div>
<div class="card">Neustart nötig<b>$(@($Summary | Where-Object RebootRequired).Count)</b></div>
</div>
<h2>Übersicht</h2>
<table><tr><th>Computer</th><th>Status</th><th>OS / Build</th><th>Benutzer</th><th>WU inst./gef.</th><th>WU Fehler</th><th>winget upd./gef.</th><th>winget neu</th><th>winget Fehler</th><th>Neustart</th><th>Fehler</th></tr>
"@)
    foreach ($r in $Summary | Sort-Object Status, ComputerName) {
        [void]$sb.AppendFormat('<tr class="{0}"><td>{1}</td><td>{0}</td><td>{2} {3}</td><td>{4}</td><td>{5}/{6}</td><td>{7}</td><td>{8}/{9}</td><td>{10}</td><td>{11}</td><td>{12}</td><td>{13}</td></tr>',
            $r.Status, (& $e $r.ComputerName), (& $e $r.OS), (& $e $r.OSBuild), (& $e $r.LoggedOnUser),
            $r.WU_Installed, $r.WU_Found, $r.WU_Failed, $r.Winget_Upgraded, $r.Winget_Found, $r.Winget_Installed, $r.Winget_Failed,
            (& $e ("{0} {1}" -f $(if ($r.RebootRequired) { 'ja' } else { '' }), $r.RebootAction)), (& $e $r.Error))
    }
    [void]$sb.Append('</table>')

    $relevant = @($Details | Where-Object { $_.Action -notlike 'Skipped*' })
    if ($relevant) {
        [void]$sb.Append('<h2>Updates und Pakete</h2><table><tr><th>Priorität</th><th>Computer</th><th>Typ</th><th>Name</th><th>KB / Id</th><th>Version</th><th>Neu</th><th>Schweregrad</th><th>EPSS</th><th>CVEs / KEV</th><th>Aktion</th><th>Ergebnis</th></tr>')
        $pc = @{ 'P1 Sofort' = '#f2dede'; 'P2 Hoch' = '#fde0c5'; 'P3 Mittel' = '#fcf8e3' }
        foreach ($d in $relevant | Sort-Object { [string]$_.Priority + 'Z' }, ComputerName, Type, Name) {
            $bg = if ($d.Priority -and $pc.ContainsKey([string]$d.Priority)) { " style=`"background:$($pc[[string]$d.Priority])`"" } else { '' }
            [void]$sb.AppendFormat('<tr><td{12}>{10}</td><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{11}</td><td>{7}</td><td>{8}</td><td>{9}</td></tr>',
                (& $e $d.ComputerName), $d.Type, (& $e $d.Name), (& $e $d.Id), (& $e $d.Version), (& $e $d.Available),
                (& $e $d.Severity), (& $e ((@($d.CVEs, $d.VulnNote) | Where-Object { $_ }) -join ' | ')), (& $e $d.Action), (& $e $d.Result),
                (& $e $d.Priority), $(if ($d.EPSS) { '{0:P1}' -f [double]$d.EPSS } else { '' }), $bg)
        }
        [void]$sb.Append('</table>')
    }
    # --- Je Software / KB: auf welchen Computern ausstehend, installiert, fehlgeschlagen ---
    $bySw = @(Get-DUSoftwareStatus -Details $Details)
    if ($bySw) {
        $bySw | Select-Object Type, Name, Id, Computers, Pending, Installed, Failed, PendingOn, FailedOn, InstalledOn |
            Export-Csv -Path (Join-Path $OutputPath 'BySoftware.csv') @csv
        [void]$sb.Append('<h2>Je Software / Update</h2><table><tr><th>Typ</th><th>Software / Update</th><th>KB / Id</th><th>Rechner</th><th>ausstehend</th><th>installiert</th><th>Fehler</th><th>ausstehend auf</th><th>Fehler auf</th></tr>')
        foreach ($w in $bySw) {
            [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td{9}>{6}</td><td>{7}</td><td>{8}</td></tr>',
                $w.Type, (& $e $w.Name), (& $e $w.Id), $w.Computers, $w.Pending, $w.Installed, $w.Failed, (& $e $w.PendingOn), (& $e $w.FailedOn),
                $(if ($w.Failed) { ' style="background:#f2dede"' } else { '' }))
        }
        [void]$sb.Append('</table>')
    }
    [void]$sb.Append('</body></html>')
    $htmlPath = Join-Path $OutputPath 'Report.html'
    [System.IO.File]::WriteAllText($htmlPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($true)))

    if ($Config -and $Config.Reporting.SmtpServer -and $Config.Reporting.MailTo -and -not ($Config.Notify.Enabled -and $Config.Notify.Mail)) {
        try {
            Send-MailMessage -SmtpServer $Config.Reporting.SmtpServer -From $Config.Reporting.MailFrom -To $Config.Reporting.MailTo `
                -Subject $Title -Body $sb.ToString() -BodyAsHtml -Encoding UTF8 -Attachments (Join-Path $OutputPath 'Summary.csv') -ErrorAction Stop
            Write-DULog "Report per Mail an $($Config.Reporting.MailTo -join ', ') gesendet."
        }
        catch { Write-DULog "Mailversand fehlgeschlagen: $($_.Exception.Message)" 'WARN' }
    }
    Get-Item $htmlPath
}

# =============================================================================
# Worker-Verteilung
# =============================================================================
# ---------------------------------------------------------------------------
# Rechner außerhalb der Domäne: gespeicherte Zugangsdaten je Rechner + TrustedHosts
# Ablage: Config\Credentials\<Name>.json, Kennwort per DPAPI (LocalMachine) verschlüsselt -> nur auf diesem
# Server lesbar (GUI und geplante Tasks); Ordner nur für Administratoren und SYSTEM.
# ---------------------------------------------------------------------------
function Get-DUCredentialDir {
    $d = Join-Path $script:ModuleRoot 'Config\Credentials'
    if (-not (Test-Path $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
        try { & icacls.exe $d /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 2>&1 | Out-Null } catch { }
    }
    $d
}
function Get-DUCredKey([string]$Name) { ($Name.Trim().ToUpper()) -replace '[^\w\.-]', '_' }
function Get-DUStoredCredential {
    param([Parameter(Mandatory)][string]$ComputerName)
    if (-not $script:DUCredCache) { $script:DUCredCache = @{} }
    $f = Join-Path (Join-Path $script:ModuleRoot 'Config\Credentials') ((Get-DUCredKey $ComputerName) + '.json')
    if (-not (Test-Path -LiteralPath $f)) { return $null }
    if ($script:DUCredCache.ContainsKey($f)) { return $script:DUCredCache[$f] }
    try {
        Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
        $o = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
        $plain = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($o.Secret), $null, 'LocalMachine'))
        $c = New-Object System.Management.Automation.PSCredential ($o.User, (ConvertTo-SecureString $plain -AsPlainText -Force))
        $plain = $null
        $script:DUCredCache[$f] = $c
        $c
    }
    catch { Write-DULog "$ComputerName : gespeicherte Zugangsdaten nicht lesbar ($($_.Exception.Message))" 'WARN'; $null }
}

function Add-DUTrustedHost {
    <#
    .SYNOPSIS  Ergänzt TrustedHosts des WinRM-Clients (dieser Server) um Namen/IPs. Vorhandene Einträge bleiben erhalten.
               Nötig für Rechner außerhalb der Domäne oder Zugriff per IP-Adresse.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName)
    $cur = [string](Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction Stop).Value
    $list = @($cur -split '\s*,\s*' | Where-Object { $_ })
    if ($list -contains '*') { Write-DULog 'TrustedHosts steht bereits auf * (alle) - nichts zu tun.'; return }
    $new = @($ComputerName | ForEach-Object { $_ -split '\s*,\s*' } | Where-Object { $_ -and $list -notcontains $_ })
    if (-not $new) { Write-DULog "TrustedHosts enthält bereits: $($ComputerName -join ', ')"; return }
    Set-Item WSMan:\localhost\Client\TrustedHosts -Value (@($list) + $new -join ',') -Force
    Write-DULog "TrustedHosts ergänzt: $($new -join ', ')" 'OK'
}

function Set-DUComputerCredential {
    <#
    .SYNOPSIS  Speichert Zugangsdaten (lokaler Admin) für Rechner außerhalb der Domäne bzw. mit eigenem Konto.
               Das Tool nutzt sie automatisch für diese Rechner (Scan, Update, Neustart, Systemdetails ...).
               Trägt die Rechner standardmäßig in TrustedHosts ein und testet die Verbindung.
    .EXAMPLE   Set-DUComputerCredential -ComputerName 192.168.5.20,KASSE01 -Credential (Get-Credential 'KASSE01\Administrator')
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName, [pscredential]$Credential, [switch]$NoTrustedHost, [switch]$NoTest)
    $ComputerName = @($ComputerName | ForEach-Object { $_ -split '\s*,\s*' } | Where-Object { $_ })
    if (-not $Credential) { $Credential = Get-Credential -Message "Lokaler Administrator für $($ComputerName -join ', ') (z. B. RECHNER\Administrator)" }
    if (-not $Credential) { throw 'Keine Zugangsdaten angegeben.' }
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $dir = Get-DUCredentialDir
    $plain = $Credential.GetNetworkCredential().Password
    $sec = [Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($plain), $null, 'LocalMachine'))
    $plain = $null
    if (-not $NoTrustedHost) { try { Add-DUTrustedHost -ComputerName $ComputerName } catch { Write-DULog "TrustedHosts: $($_.Exception.Message)" 'WARN' } }
    foreach ($c in $ComputerName) {
        $f = Join-Path $dir ((Get-DUCredKey $c) + '.json')
        [pscustomobject]@{ ComputerName = $c; User = $Credential.UserName; Secret = $sec; Saved = (Get-Date).ToString('s'); By = "$env:USERDOMAIN\$env:USERNAME" } | ConvertTo-Json | Set-Content -LiteralPath $f -Encoding UTF8
        if ($script:DUCredCache) { $script:DUCredCache.Remove($f) }
        Write-DULog "$c : Zugangsdaten gespeichert ($($Credential.UserName))" 'OK'
        $ok = $null; $err = ''
        if (-not $NoTest) {
            try { Invoke-Command -ComputerName $c -Credential $Credential -ScriptBlock { $env:COMPUTERNAME } -ErrorAction Stop | Out-Null; $ok = $true; Write-DULog "$c : WinRM-Anmeldung erfolgreich" 'OK' }
            catch { $ok = $false; $err = $_.Exception.Message; Write-DULog "$c : WinRM-Anmeldung fehlgeschlagen - $err" 'ERROR' }
        }
        [pscustomobject]@{ ComputerName = $c; User = $Credential.UserName; Test = $(if ($null -eq $ok) { 'nicht getestet' } elseif ($ok) { 'OK' } else { "Fehler: $err" }) }
    }
}
function Get-DUComputerCredential {
    <# .SYNOPSIS  Zeigt, für welche Rechner Zugangsdaten gespeichert sind (ohne Kennwort). #>
    [CmdletBinding()] param()
    $d = Join-Path $script:ModuleRoot 'Config\Credentials'
    Get-ChildItem $d -Filter *.json -ErrorAction SilentlyContinue | ForEach-Object { $o = Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json; [pscustomobject]@{ ComputerName = $o.ComputerName; User = $o.User; Saved = $o.Saved; By = $o.By } }
}
function Remove-DUComputerCredential {
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$ComputerName)
    foreach ($c in $ComputerName) { $f = Join-Path (Join-Path $script:ModuleRoot 'Config\Credentials') ((Get-DUCredKey $c) + '.json'); if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force; Write-DULog "$c : Zugangsdaten entfernt" 'OK' } }
    $script:DUCredCache = @{}
}

function Invoke-DUCommand {
    # Invoke-Command mit Zugangsdaten je Rechner: ohne -Credential werden gespeicherte Zugangsdaten (Set-DUComputerCredential)
    # für die betreffenden Rechner verwendet, alle anderen laufen wie bisher mit dem aktuellen Konto. Bei -AsJob ggf. mehrere Jobs.
    param([Parameter(Mandatory)][hashtable]$Params, [ref]$Errors)
    $names = @($Params.ComputerName)
    $groups = [ordered]@{}
    if ($Params.Credential) { $groups['*'] = @{ Cred = $Params.Credential; Names = $names } }
    else {
        foreach ($n in $names) {
            $c = Get-DUStoredCredential -ComputerName $n
            $k = if ($c) { 'u:' + $c.UserName + '|' + (Get-DUCredKey $n) } else { '-' }
            if (-not $groups.Contains($k)) { $groups[$k] = @{ Cred = $c; Names = @() } }
            $groups[$k].Names += $n
        }
    }
    $all = @()
    foreach ($g in $groups.Values) {
        $p = @{} + $Params; $p.Remove('ErrorVariable'); $p.ComputerName = $g.Names
        if ($g.Cred) { $p.Credential = $g.Cred }
        $ev = $null
        Microsoft.PowerShell.Core\Invoke-Command @p -ErrorVariable ev
        if ($ev) { $all += @($ev) }
    }
    if ($Errors) { $Errors.Value = $all }
}

function Invoke-DUOnTargets {
    # Führt einen Skriptblock auf lokalen (direkt) und entfernten Zielen (WinRM, parallel) aus.
    # Rückgabe: ein Objekt je Ziel mit ComputerName, Ok, Data, Error
    param(
        [Parameter(Mandatory)][string[]]$ComputerName,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [pscredential]$Credential,
        [int]$ThrottleLimit = 25,
        [int]$Port = $script:DUPort
    )
    $targets = @($ComputerName | Where-Object { $_ } | Sort-Object -Unique)
    $local   = @($targets | Where-Object { Test-DUIsLocal $_ })
    $remote  = @($targets | Where-Object { -not (Test-DUIsLocal $_) })

    foreach ($l in $local) {
        if (-not (Test-DUIsAdmin)) { [pscustomobject]@{ ComputerName = $l; Ok = $false; Data = $null; Error = 'Adminrechte erforderlich' }; continue }
        try { [pscustomobject]@{ ComputerName = $l; Ok = $true; Data = (& $ScriptBlock @ArgumentList); Error = $null } }
        catch { [pscustomobject]@{ ComputerName = $l; Ok = $false; Data = $null; Error = $_.Exception.Message } }
    }
    if (-not $remote) { return }

    $reach  = @(Test-DUReachability -ComputerName $remote -Port $Port)
    $online = @($reach | Where-Object Reachable | ForEach-Object ComputerName)
    foreach ($o in @($reach | Where-Object { -not $_.Reachable })) {
        [pscustomobject]@{ ComputerName = $o.ComputerName; Ok = $false; Data = $null; Error = "nicht erreichbar: $($o.Reason)" }
    }
    if (-not $online) { return }

    $icm = @{ ComputerName = $online; ScriptBlock = $ScriptBlock; ArgumentList = $ArgumentList; ThrottleLimit = $ThrottleLimit
              ErrorAction = 'SilentlyContinue' }
    if ($Credential) { $icm.Credential = $Credential }
    $seen = @{}
    $remErr = $null
    $res = @(Invoke-DUCommand $icm ([ref]$remErr))
    foreach ($r in $res) {
        if ($seen.ContainsKey($r.PSComputerName)) { continue }
        $seen[$r.PSComputerName] = $true
        [pscustomobject]@{ ComputerName = $r.PSComputerName; Ok = $true; Data = $r; Error = $null }
    }
    foreach ($e in $remErr) {
        $n = if ($e.OriginInfo) { $e.OriginInfo.PSComputerName } else { [string]$e.TargetObject }
        if ($n -and -not $seen.ContainsKey($n)) {
            $seen[$n] = $true
            [pscustomobject]@{ ComputerName = $n; Ok = $false; Data = $null; Error = $e.Exception.Message }
        }
    }
}

function Get-DUInstallerText { Get-Content (Join-Path $script:ModuleRoot 'Private\Install-DUClient.ps1') -Raw -Encoding UTF8 }

$script:InstallRemoteBlock = {
    param([string]$InstallerText, [string]$WorkerText, [string]$JobJson, [string]$WorkDir, [bool]$Remove, [bool]$Force)
    . ([scriptblock]::Create($InstallerText)) -LibraryOnly
    if ($Remove) { Install-DUClientCore -WorkDir $WorkDir -Remove }
    else { Install-DUClientCore -WorkerText $WorkerText -JobJson $JobJson -WorkDir $WorkDir -Force:$Force }
}

function Install-DUWorker {
    <#
    .SYNOPSIS
        Verteilt den Worker per WinRM dauerhaft auf Clients und richtet den geplanten Task ein.
        Ist der Worker schon aktuell (Version + Einstellungen), passiert nichts (außer mit -Force).
    .EXAMPLE
        Install-DUWorker -SearchBase 'OU=Clients,DC=firma,DC=local'
    .EXAMPLE
        Install-DUWorker -ComputerName PC001,PC002 -Force
    #>
    [CmdletBinding()]
    param(
        [string[]]$ComputerName,
        [string]$SearchBase,
        [string]$ConfigPath,
        [switch]$Force,
        [pscredential]$Credential
    )
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $targets = Resolve-DUTargets -Config $cfg -ComputerName $ComputerName -SearchBase $SearchBase
    if (-not $targets) { Write-DULog 'Keine Zielrechner.' 'WARN'; return }

    $jobJson = New-DUJobJson -Config $cfg -ScanOnly ($cfg.Deployment.Schedule.Mode -eq 'Scan') -Scheduled
    Write-DULog "Verteile Worker v$(Get-DUWorkerVersion) auf $($targets.Count) Ziele ..."
    $retries = if ($null -ne $cfg.Execution.InstallRetries) { [int]$cfg.Execution.InstallRetries } else { 2 }
    $delay   = if ($cfg.Execution.RetryDelaySeconds) { [int]$cfg.Execution.RetryDelaySeconds } else { 30 }
    $p = @{ ScriptBlock = $script:InstallRemoteBlock; Credential = $Credential
            ThrottleLimit = $cfg.Execution.ThrottleLimit; Port = $cfg.Execution.WinRMPort
            ArgumentList = (Get-DUInstallerText), (Get-DUWorkerText), $jobJson, $cfg.Execution.WorkDir, $false, [bool]$Force }
    # Vorübergehende Fehler (Rechner wacht gerade auf, WinRM noch nicht bereit, Zeitüberschreitung) automatisch wiederholen
    $todo = $targets; $final = @{}
    for ($try = 0; $try -le $retries -and $todo; $try++) {
        if ($try) {
            $w = $delay * [math]::Pow(2, $try - 1)
            Write-DULog "Wiederhole Worker-Verteilung für $($todo.Count) Rechner in $w s (Versuch $($try + 1) von $($retries + 1)): $($todo -join ', ')" 'WARN'
            Start-Sleep -Seconds $w
        }
        $again = @()
        foreach ($r in @(Invoke-DUOnTargets -ComputerName $todo @p)) {
            $err = if ($r.Ok) { [string]$r.Data.Error } else { [string]$r.Error }
            $failed = -not $r.Ok -or ($r.Data -and $r.Data.Action -eq 'Failed')
            $key = @($todo | Where-Object { ($_ -split '\.')[0] -eq ($r.ComputerName -split '\.')[0] })[0]; if (-not $key) { $key = $r.ComputerName }
            $final[$key] = $r
            if ($failed -and $try -lt $retries -and (Test-DUTransientError $err)) { $again += $key }
        }
        $todo = $again
    }
    foreach ($k in $final.Keys) { ConvertTo-DUDeployResult $final[$k] }
}

function Uninstall-DUWorker {
    <#
    .SYNOPSIS  Entfernt Worker, Arbeitsordner und geplanten Task von den Clients.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]]$ComputerName, [string]$SearchBase, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $targets = Resolve-DUTargets -Config $cfg -ComputerName $ComputerName -SearchBase $SearchBase
    if (-not $targets -or -not $PSCmdlet.ShouldProcess("$($targets.Count) Clients", 'Worker entfernen')) { return }
    Write-DULog "Entferne Worker von $($targets.Count) Zielen ..."
    $p = @{ ComputerName = $targets; ScriptBlock = $script:InstallRemoteBlock; Credential = $Credential
            ThrottleLimit = $cfg.Execution.ThrottleLimit; Port = $cfg.Execution.WinRMPort
            ArgumentList = (Get-DUInstallerText), '', '', $cfg.Execution.WorkDir, $true, $false }
    foreach ($r in Invoke-DUOnTargets @p) { ConvertTo-DUDeployResult $r }
}

function ConvertTo-DUDeployResult {
    param($R)
    $o = if ($R.Ok -and $R.Data) {
        [pscustomobject]@{ ComputerName = $R.ComputerName; Action = $R.Data.Action; Version = $R.Data.Version
                           PreviousVersion = $R.Data.PreviousVersion; Schedule = $R.Data.Schedule; Error = $R.Data.Error
                           Hint = $(if ($R.Data.Hint) { [string]$R.Data.Hint } else { Get-DUWinRMErrorHint ([string]$R.Data.Error) }); Steps = (@($R.Data.Steps) -join '; ') }
    } else {
        [pscustomobject]@{ ComputerName = $R.ComputerName; Action = 'Failed'; Version = ''; PreviousVersion = ''; Schedule = ''; Error = $R.Error
                           Hint = (Get-DUWinRMErrorHint ([string]$R.Error)); Steps = '' }
    }
    $lvl = if ($o.Action -eq 'Failed') { 'ERROR' } else { 'OK' }
    Write-DULog ("{0} : Worker {1} v{2} {3} {4}{5}{6}" -f $o.ComputerName, $o.Action, $o.Version, $o.Schedule, $o.Error, $(if ($o.Steps) { " [$($o.Steps)]" }), $(if ($o.Hint) { " -> $($o.Hint)" })) $lvl
    $o
}

$script:StatusRemoteBlock = {
    param([string]$WorkDir)
    $o = [ordered]@{ Installed = $false; Version = ''; TaskState = ''; LastRun = ''; LastTaskResult = ''; NextRun = ''
                     LastResultTime = ''; LastResultStatus = ''; RebootPending = $false }
    $w = Join-Path $WorkDir 'Worker.ps1'
    if (Test-Path $w) {
        $o.Installed = $true
        if ((Get-Content $w -Raw) -match 'DU-WORKER-VERSION:\s*([\d\.]+)') { $o.Version = $Matches[1] }
    }
    $t = Get-ScheduledTask -TaskName 'DomainUpdate-Scheduled' -ErrorAction SilentlyContinue
    if ($t) {
        $i = $t | Get-ScheduledTaskInfo
        $o.TaskState = [string]$t.State
        if ($i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { $o.LastRun = $i.LastRunTime.ToString('s') }
        $o.LastTaskResult = '0x{0:X}' -f $i.LastTaskResult
        if ($i.NextRunTime) { $o.NextRun = $i.NextRunTime.ToString('s') }
    }
    $rf = Join-Path $WorkDir 'result-scheduled.json'
    if (Test-Path $rf) {
        try {
            $r = Get-Content $rf -Raw -Encoding UTF8 | ConvertFrom-Json
            $o.LastResultTime = $r.EndTime
            $failed = [int]$r.WindowsUpdate.Failed + [int]$r.Winget.Failed
            $o.LastResultStatus = if ($r.FatalError) { "Failed: $($r.FatalError)" } elseif ($failed) { "Partial ($failed Fehler)" } else { 'Success' }
            $o.RebootPending = [bool]$r.RebootRequired
        } catch { $o.LastResultStatus = 'unlesbar' }
    }
    [pscustomobject]$o
}

function Get-DUWorkerStatus {
    <#
    .SYNOPSIS  Zeigt je Client: Worker installiert/Version, geplanter Task, letzter und nächster Lauf, letztes Ergebnis.
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [string]$SearchBase, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $targets = Resolve-DUTargets -Config $cfg -ComputerName $ComputerName -SearchBase $SearchBase
    if (-not $targets) { return }
    $current = Get-DUWorkerVersion
    $p = @{ ComputerName = $targets; ScriptBlock = $script:StatusRemoteBlock; ArgumentList = @($cfg.Execution.WorkDir)
            Credential = $Credential; ThrottleLimit = $cfg.Execution.ThrottleLimit; Port = $cfg.Execution.WinRMPort }
    foreach ($r in Invoke-DUOnTargets @p) {
        $d = $r.Data
        $o = [pscustomobject]@{
            ComputerName     = $r.ComputerName
            Reachable        = $r.Ok
            Installed        = [bool]$d.Installed
            Version          = $d.Version
            UpToDate         = ($d.Version -eq $current)
            TaskState        = $d.TaskState
            LastRun          = $d.LastRun
            NextRun          = $d.NextRun
            LastResultStatus = $d.LastResultStatus
            RebootPending    = [bool]$d.RebootPending
            Error            = $r.Error
        }
        $txt = if (-not $r.Ok) { "nicht erreichbar/Fehler: $($r.Error)" } elseif (-not $o.Installed) { 'kein Worker installiert' } else {
            "Worker v$($o.Version)$(if (-not $o.UpToDate) { " (aktuell: v$current)" }) | Task: $($o.TaskState) | letzter Lauf: $($o.LastRun) $($o.LastResultStatus) | nächster: $($o.NextRun)" }
        Write-DULog "$($o.ComputerName) : $txt"
        $o
    }
}

function Update-DUWorkerPackageIfStale {
    # ab v5.8: Client-Paket auf Deployment.PackageShare neu veröffentlichen, wenn dort ein älterer Worker oder andere Einstellungen liegen.
    # Nur aufwärts (nie eine neuere Version auf der Freigabe überschreiben); Fehler werden nur protokolliert.
    param([hashtable]$Config, [string]$ScheduledJobJson)
    $share = [string]$Config.Deployment.PackageShare
    if (-not $share) { return }
    try {
        $cur = Get-DUWorkerVersion
        $vf = Join-Path $share 'version.txt'; $jf = Join-Path $share 'job-scheduled.json'
        if (-not (Test-Path -LiteralPath $share)) { Write-DULog "Client-Paket: Freigabe $share nicht erreichbar - Worker-Paket nicht geprüft." 'WARN'; return }
        $have = if (Test-Path -LiteralPath $vf) { ([string](Get-Content -LiteralPath $vf -Raw -ErrorAction Stop)).Trim() } else { '' }
        $hv = $null; $cv = $null; [void][version]::TryParse($have, [ref]$hv); [void][version]::TryParse($cur, [ref]$cv)
        if ($hv -and $cv -and $hv -gt $cv) { Write-DULog "Client-Paket auf $share ist neuer (v$have) als dieses Toolkit (v$cur) - bleibt unverändert." 'WARN'; return }
        $oldJob = if (Test-Path -LiteralPath $jf) { ([string](Get-Content -LiteralPath $jf -Raw -Encoding UTF8)).Trim() } else { '' }
        $inf = Join-Path $share 'Install-DUClient.ps1'
        $sameInst = (Test-Path -LiteralPath $inf) -and (([string](Get-Content -LiteralPath $inf -Raw -Encoding UTF8)).Trim() -replace "`r", '') -eq ((Get-DUInstallerText).Trim() -replace "`r", '')
        if ($hv -and $cv -and $hv -eq $cv -and $oldJob -eq $ScheduledJobJson.Trim() -and $sameInst) { return }
        Write-DULog "Client-Paket auf $share ist veraltet (v$(if ($have) { $have } else { '?' }), aktuell v$cur$(if ($hv -eq $cv) { ', Einstellungen oder Installer geändert' })) - veröffentliche neu, damit die Clients per GPO nicht auf die alte Version zurückfallen ..."
        Publish-DUWorkerPackage -Path $share -ConfigPath $Config._ConfigPath | Out-Null
    }
    catch { Write-DULog "Client-Paket auf $share konnte nicht aktualisiert werden: $($_.Exception.Message)" 'WARN' }
}

function Publish-DUWorkerPackage {
    <#
    .SYNOPSIS
        Legt das Client-Paket auf einer Freigabe ab (Pull-Verteilung ohne WinRM, z. B. per GPO).
    .DESCRIPTION
        Schreibt Worker.ps1, job-scheduled.json, Install-DUClient.ps1, Install-DUClient.cmd und version.txt nach -Path.
        Clients führen Install-DUClient.ps1 als SYSTEM aus (GPO-Startskript oder GPO-Aufgabe), kopieren den Worker
        lokal (nur wenn neuer oder geänderte Einstellungen) und richten den geplanten Task ein.
    .EXAMPLE
        Publish-DUWorkerPackage -Path '\\SRV01\DomainUpdate$\Client'
    #>
    [CmdletBinding()]
    param([string]$Path, [string]$ConfigPath)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if (-not $Path) { $Path = $cfg.Deployment.PackageShare }
    if (-not $Path) { throw 'Kein Ziel angegeben (-Path oder Deployment.PackageShare in der Konfiguration).' }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null

    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    $jobJson = New-DUJobJson -Config $cfg -ScanOnly ($cfg.Deployment.Schedule.Mode -eq 'Scan') -Scheduled
    [IO.File]::WriteAllText((Join-Path $Path 'Worker.ps1'), (Get-DUWorkerText), $utf8Bom)
    [IO.File]::WriteAllText((Join-Path $Path 'Install-DUClient.ps1'), (Get-DUInstallerText), $utf8Bom)
    [IO.File]::WriteAllText((Join-Path $Path 'job-scheduled.json'), $jobJson, $utf8Bom)
    [IO.File]::WriteAllText((Join-Path $Path 'version.txt'), (Get-DUWorkerVersion), [Text.Encoding]::ASCII)
    $cmd = "@echo off`r`nrem DomainUpdate - Worker von dieser Freigabe installieren/aktualisieren (als SYSTEM oder Administrator ausfuehren)`r`n" +
           "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0Install-DUClient.ps1`" %*`r`n"
    [IO.File]::WriteAllText((Join-Path $Path 'Install-DUClient.cmd'), $cmd, [Text.Encoding]::ASCII)

    Write-DULog "Client-Paket v$(Get-DUWorkerVersion) veröffentlicht: $Path" 'OK'
    if (-not $cfg.Deployment.ResultShare) { Write-DULog 'Hinweis: Deployment.ResultShare ist leer, Clients legen ihre Ergebnisse dann nur lokal ab.' 'WARN' }
    Get-ChildItem $Path
}

function Import-DUResult {
    <#
    .SYNOPSIS
        Liest die Ergebnisse geplanter Läufe von der Ergebnis-Freigabe und erstellt daraus den Report.
    .EXAMPLE
        Import-DUResult -MaxAgeDays 14
    #>
    [CmdletBinding()]
    param([string]$Path, [int]$MaxAgeDays = 14, [string]$ConfigPath, [switch]$PassThru)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if (-not $Path) { $Path = $cfg.Deployment.ResultShare }
    if (-not $Path -or -not (Test-Path $Path)) { throw "Ergebnis-Freigabe nicht gefunden: '$Path'" }

    $runId  = 'Import-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
    $outDir = Join-Path $cfg.Reporting.OutputPath $runId
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    $script:LogFile = Join-Path $outDir 'DomainUpdate.log'

    $summary = New-Object System.Collections.Generic.List[object]
    $details = New-Object System.Collections.Generic.List[object]
    $inventory = New-Object System.Collections.Generic.List[object]
    $limit = (Get-Date).AddDays(-$MaxAgeDays)
    foreach ($f in Get-ChildItem $Path -Filter *.json -File) {
        try {
            $json = Get-Content $f.FullName -Raw -Encoding UTF8
            $row = Add-DUResultRow -ComputerName $f.BaseName -Json $json -Summary $summary -Details $details -Inventory $inventory
            if ($f.LastWriteTime -lt $limit) {
                $row.Status = 'Stale'
                $row.Error = ("Letztes Ergebnis vom {0:dd.MM.yyyy} (älter als {1} Tage) | {2}" -f $f.LastWriteTime, $MaxAgeDays, $row.Error).TrimEnd(' |')
            }
            Write-DULog "$($f.BaseName) : $($row.Status) ($($row.End))"
        }
        catch { Write-DULog "$($f.Name) : unlesbar ($($_.Exception.Message))" 'WARN' }
    }
    if (-not $summary.Count) { Write-DULog "Keine Ergebnisse in $Path." 'WARN'; return }
    Export-DUReport -Summary $summary -Details $details -Inventory $inventory -OutputPath $outDir `
        -Title "DomainUpdate geplante Läufe ($runId)" -Config $cfg | Out-Null
    try { Add-DUComplianceSnapshot -Summary @($summary | Where-Object Status -ne 'Stale') -Details $details -Config $cfg -ScanOnly $false } catch { }
    Write-DULog "Fertig: $($summary.Count) Clients. Reports: $outDir" 'OK'
    if ($PassThru) { $summary }
}

function Resolve-DUTargets {
    param([hashtable]$Config, [string[]]$ComputerName, [string]$SearchBase)
    if ($ComputerName) { return @($ComputerName | Where-Object { $_ } | Sort-Object -Unique) }
    $t = $Config.Targets
    $sb = if ($SearchBase) { $SearchBase } else { $t.SearchBase }
    @(Get-DUTargetComputer -SearchBase $sb -LdapFilter $t.LdapFilter -Type $(if ($t.Type) { $t.Type } elseif ($t.ExcludeServers -eq $false) { 'All' } else { 'Workstations' }) `
        -MaxLastLogonDays $t.MaxLastLogonDays -ExcludeComputers $t.ExcludeComputers).DNSHostName
}

# =============================================================================
# WinRM auf Clients aktivieren
# =============================================================================
function Get-DULocalIPv4 {
    @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254*' -and $_.IPAddress -ne '127.0.0.1' } | ForEach-Object IPAddress)
}

function Get-DUWinRMEnableCommand {
    # PowerShell-Befehl, der WinRM auf einem Client einschaltet; Firewall optional nur für bestimmte IPs
    param([string[]]$ManagementIP)
    $fw = if ($ManagementIP) { "Set-NetFirewallRule -Name 'WINRM-HTTP-In-TCP' -RemoteAddress @('$($ManagementIP -join "','")') -Enabled True" }
          else { "Set-NetFirewallRule -Name 'WINRM-HTTP-In-TCP' -Enabled True" }
    "`$ErrorActionPreference='Continue'; Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null; Set-Service WinRM -StartupType Automatic; Start-Service WinRM; $fw"
}

function Add-DUGpoImmediateTask {
    # Fügt einer GPO eine "Sofortige Aufgabe" (Gruppenrichtlinien-Einstellung) hinzu, die einmalig als SYSTEM läuft.
    # Schreibt ScheduledTasks.xml in SYSVOL, ergänzt die Client-Side-Extension und erhöht die GPO-Version.
    param(
        [Parameter(Mandatory)][guid]$GpoId,
        [Parameter(Mandatory)][string]$TaskName,
        [Parameter(Mandatory)][string]$PowerShellCommand
    )
    Import-Module ActiveDirectory -Verbose:$false
    $dom = Get-ADDomain
    $gpoDir = "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies\{$GpoId}"
    $stDir = Join-Path $gpoDir 'Machine\Preferences\ScheduledTasks'
    New-Item -ItemType Directory -Path $stDir -Force | Out-Null

    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($PowerShellCommand))
    $now = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $uid = '{' + ([guid]::NewGuid().ToString().ToUpper()) + '}'
    $fid = '{' + ([guid]::NewGuid().ToString().ToUpper()) + '}'
    $tn  = [System.Security.SecurityElement]::Escape($TaskName)
    $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">
  <ImmediateTaskV2 clsid="{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}" name="$tn" image="0" changed="$now" uid="$uid">
    <Properties action="C" name="$tn" runAs="NT AUTHORITY\System" logonType="S4U">
      <Task version="1.3">
        <RegistrationInfo><Author>DomainUpdate</Author><Description>Aktiviert WinRM fuer DomainUpdate (einmalig)</Description></RegistrationInfo>
        <Principals><Principal id="Author"><UserId>NT AUTHORITY\System</UserId><LogonType>S4U</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
        <Settings>
          <IdleSettings><Duration>PT5M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
          <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
          <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
          <AllowHardTerminate>true</AllowHardTerminate><AllowStartOnDemand>true</AllowStartOnDemand>
          <Enabled>true</Enabled><Hidden>false</Hidden><ExecutionTimeLimit>PT1H</ExecutionTimeLimit><Priority>7</Priority>
          <DeleteExpiredTaskAfter>PT0S</DeleteExpiredTaskAfter>
        </Settings>
        <Triggers><TimeTrigger><StartBoundary>%LocalTimeXmlEx%</StartBoundary><EndBoundary>%LocalTimeXmlEx%</EndBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
        <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc</Arguments></Exec></Actions>
      </Task>
    </Properties>
    <Filters><FilterRunOnce hidden="1" not="0" bool="AND" id="$fid"/></Filters>
  </ImmediateTaskV2>
</ScheduledTasks>
"@
    [IO.File]::WriteAllText((Join-Path $stDir 'ScheduledTasks.xml'), $xml, (New-Object System.Text.UTF8Encoding($false)))

    # Client-Side-Extension "Geplante Aufgaben" eintragen und Version erhöhen (AD + GPT.INI müssen übereinstimmen)
    $dn = "CN={$GpoId},CN=Policies,CN=System,$($dom.DistinguishedName)"
    $ad = Get-ADObject -Identity $dn -Properties gPCMachineExtensionNames, versionNumber
    $map = @{}
    foreach ($m in [regex]::Matches([string]$ad.gPCMachineExtensionNames, '\[([^\]]+)\]')) {
        $g = @([regex]::Matches($m.Groups[1].Value, '\{[0-9A-Fa-f\-]+\}') | ForEach-Object { $_.Value.ToUpper() })
        if ($g.Count) { $map[$g[0]] = @($g | Select-Object -Skip 1) }
    }
    $tool = '{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}'
    foreach ($cse in '{00000000-0000-0000-0000-000000000000}', '{AADCED64-746C-4633-A97C-D61349046527}') {
        if (-not $map.ContainsKey($cse)) { $map[$cse] = @() }
        if ($map[$cse] -notcontains $tool) { $map[$cse] = @($map[$cse]) + $tool }
    }
    $ext = ($map.Keys | Sort-Object | ForEach-Object { '[' + $_ + ((@($map[$_]) | Sort-Object) -join '') + ']' }) -join ''

    $ver = [int]$ad.versionNumber
    $newVer = (($ver -shr 16) -shl 16) + (($ver -band 0xFFFF) + 1)
    Set-ADObject -Identity $dn -Replace @{ gPCMachineExtensionNames = $ext; versionNumber = $newVer }
    $ini = Join-Path $gpoDir 'GPT.INI'
    $iniText = if (Test-Path $ini) { Get-Content $ini -Raw } else { "[General]`r`n" }
    if ($iniText -match 'Version=\d+') { $iniText = $iniText -replace 'Version=\d+', "Version=$newVer" } else { $iniText = $iniText.TrimEnd() + "`r`nVersion=$newVer`r`n" }
    [IO.File]::WriteAllText($ini, $iniText, [Text.Encoding]::ASCII)
    Write-DULog "Sofortige Aufgabe '$TaskName' in GPO eingetragen (läuft einmalig je Client beim nächsten Gruppenrichtlinien-Update, ohne Neustart)." 'OK'
}

function Enable-DUWinRMGpo {
    <#
    .SYNOPSIS
        Legt die GPO "DomainUpdate - WinRM fuer Update-Server" an bzw. aktualisiert sie und verknüpft sie mit der OU:
        WinRM-Dienst automatisch, Listener per Richtlinie, Firewall TCP 5985 nur von den Management-IPs.
        Benötigt das Modul GroupPolicy (GPMC) und Rechte zum Anlegen/Verknüpfen von GPOs.
    .EXAMPLE
        Enable-DUWinRMGpo -TargetOU 'OU=Clients,DC=firma,DC=local' -ManagementIP 192.168.1.10
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$TargetOU,
        [string[]]$ManagementIP = (Get-DULocalIPv4),
        [string]$GpoName = 'DomainUpdate - WinRM fuer Update-Server',
        [int]$Port = 5985,
        [bool]$ImmediateTask = $true
    )
    if (-not (Get-Module -ListAvailable GroupPolicy)) {
        throw 'Modul GroupPolicy fehlt. Server: Install-WindowsFeature GPMC | Windows 11: Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0'
    }
    Import-Module GroupPolicy -Verbose:$false
    if (-not $ManagementIP) { throw 'Keine Management-IP angegeben.' }
    $ra4 = $ManagementIP -join ','
    if (-not $PSCmdlet.ShouldProcess("GPO '$GpoName' -> $TargetOU", 'Anlegen/Aktualisieren und verknüpfen')) { return }

    $gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
    if (-not $gpo) {
        $gpo = New-GPO -Name $GpoName -Comment 'Aktiviert WinRM fuer DomainUpdate (Dienst, Listener, Firewall nur vom Update-Server).'
        Write-DULog "GPO angelegt: $GpoName" 'OK'
    }
    else { Write-DULog "GPO vorhanden, wird aktualisiert: $GpoName" }

    $k = 'HKLM\Software\Policies\Microsoft\Windows\WinRM\Service'
    Set-GPRegistryValue -Name $GpoName -Key $k -ValueName 'AllowAutoConfig' -Type DWord  -Value 1   | Out-Null
    Set-GPRegistryValue -Name $GpoName -Key $k -ValueName 'IPv4Filter'      -Type String -Value '*' | Out-Null
    Set-GPRegistryValue -Name $GpoName -Key $k -ValueName 'IPv6Filter'      -Type String -Value '*' | Out-Null
    Set-GPPrefRegistryValue -Name $GpoName -Context Computer -Action Update -Key 'HKLM\SYSTEM\CurrentControlSet\Services\WinRM' `
        -ValueName 'Start' -Type DWord -Value 2 | Out-Null
    $rule = "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=$Port|RA4=$ra4|Profile=Domain|Profile=Private|App=System|" +
            'Name=DomainUpdate WinRM (HTTP-In)|Desc=WinRM nur vom Update-Server|'
    Set-GPRegistryValue -Name $GpoName -Key 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules' `
        -ValueName 'DomainUpdate-WinRM-HTTP-In' -Type String -Value $rule | Out-Null
    Write-DULog "GPO-Einstellungen gesetzt: Dienst automatisch, Listener, Firewall $Port nur von $ra4"

    # Sofortige Aufgabe: schaltet WinRM ohne Neustart ein, sobald der Client die GPO verarbeitet
    if ($ImmediateTask) {
        try { Add-DUGpoImmediateTask -GpoId $gpo.Id -TaskName 'DomainUpdate WinRM aktivieren' -PowerShellCommand (Get-DUWinRMEnableCommand -ManagementIP $ManagementIP) }
        catch { Write-DULog "Sofortige Aufgabe konnte nicht eingetragen werden: $($_.Exception.Message) (Clients brauchen dann einen Neustart)" 'WARN' }
    }

    $linked = (Get-GPInheritance -Target $TargetOU).GpoLinks | Where-Object DisplayName -eq $GpoName
    if (-not $linked) { New-GPLink -Name $GpoName -Target $TargetOU -LinkEnabled Yes | Out-Null; Write-DULog "GPO verknüpft mit $TargetOU" 'OK' }
    else { Write-DULog "GPO ist bereits mit $TargetOU verknüpft." }
    $when = if ($ImmediateTask) { 'ohne Neustart beim nächsten Gruppenrichtlinien-Update (automatisch alle 90-120 Minuten, sofort mit gpupdate oder Neustart/Anmeldung)' } else { 'nach Gruppenrichtlinien-Update und Neustart' }
    Write-DULog "Clients schalten WinRM $when ein. Kontrolle am Client: gpresult /r /scope computer" 'OK'
    [pscustomobject]@{ GpoName = $GpoName; TargetOU = $TargetOU; ManagementIP = $ra4; GpoId = $gpo.Id }
}

function Enable-DUWinRMRemote {
    <#
    .SYNOPSIS
        Schaltet WinRM sofort auf Clients ein, die noch kein WinRM haben: startet den Befehl per WMI/DCOM
        (Win32_Process.Create). Benötigt Adminrechte auf dem Client und offene RPC/DCOM-Ports
        ("Windows-Verwaltungsinstrumentation (WMI-In)" bzw. Remoteverwaltung). Danach wird Port 5985 erneut geprüft.
        Lokale Namen werden direkt auf diesem Rechner ausgeführt.
    .EXAMPLE
        Enable-DUWinRMRemote -ComputerName PC001,PC002 -ManagementIP 192.168.1.10
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string[]]$ComputerName,
        [string[]]$ManagementIP = (Get-DULocalIPv4),
        [pscredential]$Credential,
        [int]$WaitSeconds = 20
    )
    $cmd = Get-DUWinRMEnableCommand -ManagementIP $ManagementIP
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    $line = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $enc"
    $started = @{}
    $results = @{}

    foreach ($c in $ComputerName) {
        if (Test-DUIsLocal $c) {
            try { & ([scriptblock]::Create($cmd)); $results[$c] = 'lokal aktiviert'; $started[$c] = $true }
            catch { $results[$c] = "Fehler lokal: $($_.Exception.Message)" }
            continue
        }
        try {
            $so = New-CimSessionOption -Protocol Dcom
            $sp = @{ ComputerName = $c; SessionOption = $so; ErrorAction = 'Stop'; OperationTimeoutSec = 30 }
            if ($Credential) { $sp.Credential = $Credential }
            $s = New-CimSession @sp
            $r = Invoke-CimMethod -CimSession $s -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $line }
            Remove-CimSession $s
            if ($r.ReturnValue -eq 0) { $started[$c] = $true; $results[$c] = 'gestartet (DCOM)'; Write-DULog "$c : Aktivierung per DCOM gestartet" }
            else { $results[$c] = "Win32_Process.Create Rückgabe $($r.ReturnValue)"; Write-DULog "$c : $($results[$c])" 'WARN' }
        }
        catch {
            $m = $_.Exception.Message
            $results[$c] = if ($m -match 'Zeitüberschreitung|timeout|timed out|RPC') {
                'DCOM/WMI von der Client-Firewall blockiert -> GPO nutzen + Client neu starten, oder Einrichtung\WinRM-Aktivieren.cmd am Client'
            } elseif ($m -match 'Zugriff verweigert|Access is denied|Access denied') {
                'Zugriff verweigert -> Konto ist auf dem Client kein lokaler Administrator'
            } else { "DCOM/WMI nicht erreichbar: $m" }
            Write-DULog "$c : $($results[$c])" 'WARN'
        }
    }

    if ($started.Count) {
        Write-DULog "Warte $WaitSeconds s und prüfe Port 5985 ..."
        Start-Sleep -Seconds $WaitSeconds
    }
    $check = @{}
    foreach ($r in Test-DUReachability -ComputerName $ComputerName) { $check[$r.ComputerName] = $r }
    foreach ($c in $ComputerName) {
        $ok = [bool]$check[$c].Reachable
        $lvl = if ($ok) { 'OK' } else { 'WARN' }
        $msg = if ($ok) { 'WinRM erreichbar' } else { "WinRM noch nicht erreichbar ($($check[$c].Reason))" }
        Write-DULog "$c : $($results[$c]) -> $msg" $lvl
        [pscustomobject]@{ ComputerName = $c; Step = $results[$c]; WinRM = $ok; Reason = $check[$c].Reason }
    }
    if (@($ComputerName | Where-Object { -not $check[$_].Reachable }).Count) {
        Write-DULog 'Wo DCOM blockiert ist: GPO-Weg nutzen ("WinRM-GPO für OU") oder Einrichtung\WinRM-Aktivieren.cmd einmal am Client ausführen.' 'WARN'
    }
}

# =============================================================================
# Zeitgesteuerter Neustart (auch Server)
# =============================================================================
# Auf dem Ziel wird eine einmalige SYSTEM-Aufgabe "DomainUpdate-Reboot" angelegt. Sie startet zur
# geplanten Zeit Reboot.ps1: optional nur wenn ein Neustart aussteht, Vorwarnung per shutdown /c.
$script:RebootSetBlock = {
    param([string]$AtIso, [int]$WarnMinutes, [string]$Message, [bool]$OnlyIfRequired, [string]$WorkDir,
          [string]$Repeat = 'Once', [string[]]$Days = @(), [string]$Action = 'Restart', [string]$GuardScript, [int]$MaxWaitMinutes = 0)
    $ErrorActionPreference = 'Stop'
    if (-not $WorkDir) { $WorkDir = 'C:\ProgramData\DomainUpdate' }
    if (-not $GuardScript) { throw 'Interner Fehler: Schutzskript fehlt.' }
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    $at = [datetime]::ParseExact($AtIso, 'yyyy-MM-ddTHH:mm', [Globalization.CultureInfo]::InvariantCulture)
    if ($Repeat -eq 'Once' -and $at -lt (Get-Date).AddMinutes(1)) { throw "Zeitpunkt $($at.ToString('dd.MM.yyyy HH:mm')) liegt in der Vergangenheit." }
    # Reboot.ps1 = Schutzskript (Private\PowerGuard.ps1): wartet auf laufende Installationen, fährt sonst NICHT herunter
    $script = $GuardScript
    [IO.File]::WriteAllText((Join-Path $WorkDir 'Reboot.ps1'), $script, (New-Object Text.UTF8Encoding($true)))
    $recurring = $Repeat -ne 'Once'
    $cfgName = if ($recurring) { 'reboot-recurring.json' } else { 'reboot.json' }
    $taskName = if ($recurring) { 'DomainUpdate-RebootRecurring' } else { 'DomainUpdate-Reboot' }
    @{ At = $at.ToString('s'); WarnMinutes = $WarnMinutes; Message = $Message; OnlyIfRequired = $OnlyIfRequired; Repeat = $Repeat; Days = @($Days); Action = $Action
       MaxWaitMinutes = $MaxWaitMinutes; Source = $(if ($recurring) { 'Zeitplan' } else { 'geplant' }) } |
        ConvertTo-Json | Set-Content -Path (Join-Path $WorkDir $cfgName) -Encoding UTF8
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$WorkDir\Reboot.ps1`" -ConfigFile $cfgName"
    $trg = switch ($Repeat) {
        'Daily'  { New-ScheduledTaskTrigger -Daily -At $at }
        'Weekly' { New-ScheduledTaskTrigger -Weekly -DaysOfWeek $(if ($Days) { $Days } else { $at.DayOfWeek.ToString() }) -At $at }
        default  { New-ScheduledTaskTrigger -Once -At $at }
    }
    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 24)
    $what = if ($Action -eq 'Shutdown') { 'Herunterfahren' } else { 'Neustart' }
    $when = switch ($Repeat) { 'Daily' { "täglich $($at.ToString('HH:mm'))" } 'Weekly' { "wöchentlich $((@($(if ($Days) { $Days } else { $at.DayOfWeek.ToString() })) -join ',')) $($at.ToString('HH:mm'))" } default { $at.ToString('dd.MM.yyyy HH:mm') } }
    $desc = 'DomainUpdate: geplanter {0} {1}, Vorwarnung {2} min, nur wenn nötig: {3}' -f $what, $when, $WarnMinutes, $(if ($OnlyIfRequired) { 'ja' } else { 'nein' })
    Register-ScheduledTask -TaskName $taskName -Action $act -Trigger $trg -Principal $pri -Settings $set -Description $desc -Force | Out-Null
    [pscustomobject]@{ At = "$what $when"; OnlyIfRequired = $OnlyIfRequired; WarnMinutes = $WarnMinutes }
}

$script:RebootGetBlock = {
    param([string]$WorkDir)
    if (-not $WorkDir) { $WorkDir = 'C:\ProgramData\DomainUpdate' }
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    $os = Get-CimInstance Win32_OperatingSystem
    $user = (Get-CimInstance Win32_ComputerSystem).UserName
    $t = Get-ScheduledTask -TaskName 'DomainUpdate-Reboot' -ErrorAction SilentlyContinue
    $o = [ordered]@{ Planned = ''; OnlyIfRequired = ''; State = 'kein Neustart geplant'; LastRun = ''; LastLog = ''; Recurring = ''
                     RebootPending = [bool]$pending; LastBoot = $os.LastBootUpTime.ToString('dd.MM.yyyy HH:mm'); LoggedOnUser = $user; OS = $os.Caption }
    $tr = Get-ScheduledTask -TaskName 'DomainUpdate-RebootRecurring' -ErrorAction SilentlyContinue
    if ($tr) {
        $ni = ($tr | Get-ScheduledTaskInfo).NextRunTime
        $o.Recurring = ($tr.Description -replace '^DomainUpdate: geplanter ', '') + $(if ($ni -and $ni.Year -gt 2000) { ", nächster $($ni.ToString('dd.MM. HH:mm'))" })
        if (-not $t) { $o.State = 'wiederkehrend' }
    }
    if ($t) {
        $i = $t | Get-ScheduledTaskInfo
        $cfgFile = Join-Path $WorkDir 'reboot.json'
        if (Test-Path $cfgFile) { $c = Get-Content $cfgFile -Raw | ConvertFrom-Json; $o.OnlyIfRequired = [bool]$c.OnlyIfRequired }
        $start = [datetime]$t.Triggers[0].StartBoundary
        $o.Planned = $start.ToString('dd.MM.yyyy HH:mm')
        $o.State = if ($start -gt (Get-Date)) { 'geplant' } elseif ($i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { 'ausgeführt' } else { 'abgelaufen (Rechner war aus?)' }
        if ($i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { $o.LastRun = $i.LastRunTime.ToString('dd.MM.yyyy HH:mm') }
    }
    $logFile = Join-Path $WorkDir 'reboot.log'
    if (Test-Path $logFile) { $o.LastLog = (Get-Content $logFile -Tail 1) }
    # Neustart/Herunterfahren, das auf eine laufende Installation wartet (Schutzskript, ab 5.1.1)
    foreach ($tn in 'DomainUpdate-PowerNow', 'DomainUpdate-Reboot', 'DomainUpdate-RebootRecurring') {
        $pt = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        if ($pt -and $pt.State -eq 'Running') {
            $o.State = if ($o.LastLog -match 'WARTET') { 'wartet auf Installation' } else { 'Neustart läuft (Vorwarnzeit)' }
            break
        }
    }
    [pscustomobject]$o
}

$script:RebootClearBlock = {
    param([bool]$IncludeRecurring = $true)
    $had = $false
    foreach ($tn in @('DomainUpdate-Reboot', 'DomainUpdate-PowerNow') + $(if ($IncludeRecurring) { 'DomainUpdate-RebootRecurring' })) {
        $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
        if ($t) { if ($t.State -eq 'Running') { Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue }; Unregister-ScheduledTask -TaskName $tn -Confirm:$false; $had = $true }
    }
    & shutdown.exe /a 2>$null | Out-Null
    $aborted = ($LASTEXITCODE -eq 0)
    [pscustomobject]@{ TaskRemoved = $had; CountdownAborted = $aborted }
}

function ConvertTo-DURebootTime {
    # '22:00' -> nächstes Vorkommen; '2026-12-12 22:00' / '12.12.2026 22:00' -> genau dann; [datetime] bleibt
    param($At)
    if ($At -is [datetime]) { return $At }
    $s = ([string]$At).Trim()
    if ($s -match '^\d{1,2}:\d{2}$') {
        $t = [datetime]::Today.Add([timespan]::Parse($s))
        if ($t -le (Get-Date).AddMinutes(1)) { $t = $t.AddDays(1) }
        return $t
    }
    $de = [Globalization.CultureInfo]::GetCultureInfo('de-DE')
    foreach ($f in 'dd.MM.yyyy HH:mm', 'd.M.yyyy H:mm', 'yyyy-MM-dd HH:mm', 'yyyy-MM-ddTHH:mm') {
        $r = [datetime]::MinValue
        if ([datetime]::TryParseExact($s, $f, $de, 'None', [ref]$r)) { return $r }
    }
    throw "Ungültiger Neustart-Zeitpunkt '$s' (Beispiele: 22:00 oder 12.12.2026 22:00)."
}

function Set-DURebootSchedule {
    <#
    .SYNOPSIS  Plant auf den Zielen einen Neustart/ein Herunterfahren - einmalig, täglich oder wöchentlich (Clients und Server).
    .PARAMETER At  Zeitpunkt: '22:00' (nächstes Vorkommen), '12.12.2026 22:00' oder [datetime].
    .PARAMETER OnlyIfRequired  Nur neu starten, wenn zur geplanten Zeit ein Neustart aussteht.
    .PARAMETER Repeat  Once (Standard), Daily oder Weekly. Wiederkehrende Pläne laufen als eigene Aufgabe
               'DomainUpdate-RebootRecurring' und bleiben neben einem einmaligen Plan bestehen.
    .PARAMETER DaysOfWeek  Bei Weekly: Wochentage (Standard: Wochentag von -At).
    .PARAMETER Action  Restart (Standard) oder Shutdown.
    .EXAMPLE   Set-DURebootSchedule -ComputerName SRV-DB01,SRV-WEB01 -At '13.12.2026 22:00' -WarnMinutes 5 -OnlyIfRequired
    .EXAMPLE   Set-DURebootSchedule -ComputerName WSCLIENT -At '03:00' -Repeat Weekly -DaysOfWeek Sunday
    .EXAMPLE   Set-DURebootSchedule -ComputerName WSCLIENT -At '20:00' -Repeat Daily -Action Shutdown
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string[]]$ComputerName,
        [Parameter(Mandatory)]$At,
        [int]$WarnMinutes = -1,
        [string]$Message,
        [switch]$OnlyIfRequired,
        [ValidateSet('Once', 'Daily', 'Weekly')][string]$Repeat = 'Once',
        [ValidateSet('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')][string[]]$DaysOfWeek,
        [ValidateSet('Restart', 'Shutdown')][string]$Action = 'Restart',
        [string]$ConfigPath,
        [pscredential]$Credential
    )
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $when = ConvertTo-DURebootTime $At
    if ($WarnMinutes -lt 0) { $WarnMinutes = [int]$cfg.Reboot.DelayMinutes }
    if (-not $Message) { $Message = [string]$cfg.Reboot.Message }
    $what = if ($Action -eq 'Shutdown') { 'Herunterfahren' } else { 'Neustart' }
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "$what planen für $($when.ToString('dd.MM.yyyy HH:mm')) ($Repeat)")) { return }
    Write-DULog "Plane $what ($Repeat) ab $($when.ToString('dd.MM.yyyy HH:mm')) auf $(@($ComputerName).Count) Computern (Vorwarnung $WarnMinutes min, nur wenn nötig: $([bool]$OnlyIfRequired))."
    $res = Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:RebootSetBlock -Credential $Credential `
        -ArgumentList $when.ToString('yyyy-MM-ddTHH:mm'), $WarnMinutes, $Message, ([bool]$OnlyIfRequired), $cfg.Execution.WorkDir, $Repeat, @($DaysOfWeek), $Action, $script:DUPowerGuardScript, (Get-DUPowerWaitMinutes $cfg)
    foreach ($r in $res) {
        $txt = if ($r.Ok) { "geplant: $($r.Data.At)$(if ($OnlyIfRequired) { ' (nur wenn nötig)' })" } else { "FEHLER: $($r.Error)" }
        Write-DULog "$($r.ComputerName) : Neustartplan | $txt" $(if ($r.Ok) { 'OK' } else { 'ERROR' })
        [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = $r.Ok; Planned = if ($r.Ok) { $r.Data.At } else { '' }; Message = $txt }
    }
}

function Get-DURebootSchedule {
    <#
    .SYNOPSIS  Zeigt geplante Neustarts, ausstehenden Neustart, letzten Start und angemeldeten Benutzer.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:RebootGetBlock -ArgumentList $cfg.Execution.WorkDir -Credential $Credential) {
        if ($r.Ok) {
            $d = $r.Data
            $txt = if ($d.Planned) { "$($d.State): $($d.Planned)$(if ($d.OnlyIfRequired) { ' (nur wenn nötig)' })" } else { $d.State }
            $txt += " | Neustart ausstehend: $(if ($d.RebootPending) { 'ja' } else { 'nein' }) | letzter Start $($d.LastBoot)"
            if ($d.Recurring) { $txt += " | wiederkehrend: $($d.Recurring)" }
            if ($d.LoggedOnUser) { $txt += " | angemeldet: $($d.LoggedOnUser)" }
            Write-DULog "$($r.ComputerName) : Neustartplan | $txt"
            [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = $true; Planned = $d.Planned; State = $d.State; OnlyIfRequired = $d.OnlyIfRequired; Recurring = $d.Recurring
                               RebootPending = $d.RebootPending; LastBoot = $d.LastBoot; LastRun = $d.LastRun; LastLog = $d.LastLog; LoggedOnUser = $d.LoggedOnUser; Message = $txt }
        }
        else {
            Write-DULog "$($r.ComputerName) : Neustartplan | FEHLER: $($r.Error)" 'ERROR'
            [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = $false; Planned = ''; State = ''; Message = "FEHLER: $($r.Error)" }
        }
    }
}

function Clear-DURebootSchedule {
    <#
    .SYNOPSIS  Hebt geplante Neustarts auf und bricht einen laufenden Neustart-Countdown ab (shutdown /a).
    .PARAMETER KeepRecurring  Wiederkehrenden Plan behalten, nur den einmaligen entfernen.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]]$ComputerName, [switch]$KeepRecurring, [pscredential]$Credential)
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), 'Geplanten Neustart abbrechen')) { return }
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:RebootClearBlock -ArgumentList (-not $KeepRecurring) -Credential $Credential) {
        $txt = if (-not $r.Ok) { "FEHLER: $($r.Error)" } else {
            $p = @(); if ($r.Data.TaskRemoved) { $p += 'Plan entfernt' }; if ($r.Data.CountdownAborted) { $p += 'Countdown abgebrochen' }
            if ($p) { $p -join ', ' } else { 'kein Neustart geplant' }
        }
        Write-DULog "$($r.ComputerName) : Neustartplan | $txt" $(if ($r.Ok) { 'OK' } else { 'ERROR' })
        [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = $r.Ok; Message = $txt }
    }
}

# =============================================================================
# Neustart / Herunterfahren sofort (unabhängig von Updates)
# =============================================================================
$script:PowerNowBlock = {
    param([string]$Mode, [int]$WarnMinutes, [string]$Message, [bool]$Force)
    $busy = @()
    if (-not $Force) {
        $m = $null
        if ([System.Threading.Mutex]::TryOpenExisting('Global\DomainUpdateWorker', [ref]$m)) { $busy += 'DomainUpdate-Worker läuft'; $m.Dispose() }
        try { if ((New-Object -ComObject Microsoft.Update.Installer).IsBusy) { $busy += 'Windows Update installiert' } } catch { }
        if (Get-Process -Name TiWorker, wusa, DismHost -ErrorAction SilentlyContinue) { $busy += 'Installation (TiWorker/wusa/DISM)' }
        $msi = @(Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match '(?i)\s[/-](i|x|p|package|uninstall)\b' })
        if ($msi) { $busy += 'MSI-Installation' }
    }
    if ($busy) { return [pscustomobject]@{ Done = $false; Busy = ($busy -join ', '); User = '' } }
    $user = try { (Get-CimInstance Win32_ComputerSystem).UserName } catch { '' }
    $msg = if ($Message) { $Message -f $WarnMinutes } else { 'Der Computer wird vom Administrator in {0} Minute(n) neu gestartet bzw. heruntergefahren. Bitte Arbeit speichern.' -f $WarnMinutes }
    $sw = if ($Mode -eq 'Shutdown') { '/s' } else { '/r' }
    $a = @($sw, '/t', ([int]$WarnMinutes * 60), '/d', 'p:0:0')
    if ($WarnMinutes -gt 0) { $a += @('/c', $msg) }
    if ($WarnMinutes -eq 0) { $a += '/f' }
    & shutdown.exe @a 2>&1 | Out-Null
    [pscustomobject]@{ Done = ($LASTEXITCODE -eq 0); Busy = ''; User = $user; Code = $LASTEXITCODE }
}

function Invoke-DUPowerAction {
    param([string[]]$ComputerName, [string]$Mode, [int]$WarnMinutes, [string]$Message, [switch]$Force, [int]$MaxWaitMinutes = -1, [pscredential]$Credential)
    $what = if ($Mode -eq 'Shutdown') { 'Herunterfahren' } else { 'Neustart' }
    if ($Force) {
        # ausdrücklich ohne Prüfung (GUI: Minuten mit !)
        Write-DULog "$what auf $(@($ComputerName).Count) Computern (Vorwarnung $WarnMinutes min, OHNE Installations-Prüfung)."
        foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:PowerNowBlock -ArgumentList $Mode, $WarnMinutes, $Message, $true -Credential $Credential) {
            $lvl = 'OK'
            $txt = if (-not $r.Ok) { $lvl = 'ERROR'; "FEHLER: $($r.Error)" }
                   elseif ($r.Data.Done) { "$what ausgelöst$(if ($WarnMinutes -gt 0) { " in $WarnMinutes min" }) (ohne Prüfung)$(if ($r.Data.User) { " (angemeldet: $($r.Data.User))" })" }
                   else { $lvl = 'ERROR'; "shutdown.exe Code $($r.Data.Code)" }
            Write-DULog "$($r.ComputerName) : Neustartplan | $txt" $lvl
            [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = ($r.Ok -and $r.Data.Done); Message = $txt }
        }
        return
    }
    $cfg = try { Import-DUConfig } catch { $null }
    if ($MaxWaitMinutes -lt 0) { $MaxWaitMinutes = Get-DUPowerWaitMinutes $cfg }
    $wd = if ($cfg) { [string]$cfg.Execution.WorkDir } else { '' }
    $limTxt = if ($MaxWaitMinutes -gt 0) { "bis zu $MaxWaitMinutes min" } else { 'bis sie abgeschlossen ist' }
    Write-DULog "$what auf $(@($ComputerName).Count) Computern (Vorwarnung $WarnMinutes min; läuft eine Installation, wird $limTxt gewartet)."
    foreach ($r in Start-DUGuardedPower -ComputerName $ComputerName -Mode $Mode -WarnMinutes $WarnMinutes -Message $Message -MaxWaitMinutes $MaxWaitMinutes `
            -WorkDir $wd -Source 'Administrator' -Reason 'p:0:0' -Credential $Credential) {
        $lvl = 'OK'
        $txt = if (-not $r.Ok) { $lvl = 'ERROR'; "FEHLER: $($r.Error)" }
               elseif ($r.Data.Busy) { $lvl = 'WARN'; "WARTET auf Installation ($($r.Data.Busy)) - $what folgt danach mit $WarnMinutes min Vorwarnung$(if ($MaxWaitMinutes -gt 0) { " (max. $MaxWaitMinutes min)" }). Abbrechen: GUI Neustart / Herunterfahren > Geplante oder wartende Neustarts abbrechen (Clear-DURebootSchedule)" }
               else { "$what ausgelöst$(if ($WarnMinutes -gt 0) { " in $WarnMinutes min (Vorwarnzeit wird überwacht)" })$(if ($r.Data.User) { " (angemeldet: $($r.Data.User))" })" }
        Write-DULog "$($r.ComputerName) : Neustartplan | $txt" $lvl
        [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = [bool]$r.Ok; Waiting = [bool]($r.Ok -and $r.Data.Busy); Message = $txt }
    }
}

function Restart-DUComputer {
    <#
    .SYNOPSIS  Startet Computer sofort bzw. nach Vorwarnung neu - unabhängig von Updates.
               Läuft gerade eine Installation, wartet der Rechner bis zu -MaxWaitMinutes (Standard
               Reboot.MaxBusyWaitMinutes = 60) und startet erst danach neu; -Force = ohne Prüfung.
    .EXAMPLE   Restart-DUComputer -ComputerName WSCLIENT -WarnMinutes 5
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$ComputerName, [int]$WarnMinutes = 2, [string]$Message, [switch]$Force, [int]$MaxWaitMinutes = -1, [pscredential]$Credential)
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "Neustart in $WarnMinutes min")) { return }
    Invoke-DUPowerAction -ComputerName $ComputerName -Mode Restart -WarnMinutes $WarnMinutes -Message $Message -Force:$Force -MaxWaitMinutes $MaxWaitMinutes -Credential $Credential
}

function Stop-DUComputer {
    <#
    .SYNOPSIS  Fährt Computer sofort bzw. nach Vorwarnung herunter (Aufwecken danach mit Send-DUWakeOnLan).
               Läuft gerade eine Installation, wird zuerst gewartet (wie Restart-DUComputer); -Force = ohne Prüfung.
    .EXAMPLE   Stop-DUComputer -ComputerName WSCLIENT -WarnMinutes 10
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$ComputerName, [int]$WarnMinutes = 2, [string]$Message, [switch]$Force, [int]$MaxWaitMinutes = -1, [pscredential]$Credential)
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "Herunterfahren in $WarnMinutes min")) { return }
    Invoke-DUPowerAction -ComputerName $ComputerName -Mode Shutdown -WarnMinutes $WarnMinutes -Message $Message -Force:$Force -MaxWaitMinutes $MaxWaitMinutes -Credential $Credential
}

# =============================================================================
# Prüfen, ob auf einem Computer gerade installiert wird
# =============================================================================
$script:ActivityBlock = {
    $busy = New-Object System.Collections.Generic.List[string]
    $hint = New-Object System.Collections.Generic.List[string]
    # eigener Worker (Mutex bzw. laufende Aufgabe)
    $m = $null
    if ([System.Threading.Mutex]::TryOpenExisting('Global\DomainUpdateWorker', [ref]$m)) { $busy.Add('DomainUpdate-Worker läuft'); $m.Dispose() }
    else {
        foreach ($tn in 'DomainUpdate-Worker', 'DomainUpdate-Scheduled') {
            $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
            if ($t -and $t.State -eq 'Running') { $busy.Add("Aufgabe $tn läuft") }
        }
    }
    # Windows Update Installer-API
    try { if ((New-Object -ComObject Microsoft.Update.Installer).IsBusy) { $busy.Add('Windows Update installiert gerade') } } catch { }
    # Installationsprozesse
    $procs = @(Get-CimInstance Win32_Process -Filter "Name='msiexec.exe' OR Name='TiWorker.exe' OR Name='wusa.exe' OR Name='winget.exe' OR Name='choco.exe' OR Name='MoUsoCoreWorker.exe' OR Name='DismHost.exe'" -ErrorAction SilentlyContinue)
    $msi = @($procs | Where-Object { $_.Name -eq 'msiexec.exe' -and $_.CommandLine -match '(?i)\s[/-](i|x|p|f|update|package|uninstall)\b' })
    if ($msi) { $busy.Add("MSI-Installation ($($msi.Count))") }
    # TiWorker/DISM laufen nach fast jedem Scan oder Defender-Update im Hintergrund weiter -> nur Hinweis, nicht 'beschäftigt'
    # (blockiert tatsächlich eine Installation, meldet das die Windows-Update-API über IsBusy bzw. der Worker wartet selbst)
    if ($procs | Where-Object Name -eq 'TiWorker.exe')  { $hint.Add('Windows-Modulinstaller aktiv (TiWorker)') }
    if ($procs | Where-Object Name -eq 'wusa.exe')      { $busy.Add('wusa (Update-Paket) läuft') }
    if ($procs | Where-Object Name -eq 'DismHost.exe')  { $hint.Add('DISM aktiv') }
    if ($procs | Where-Object Name -eq 'winget.exe')    { $busy.Add('winget läuft') }
    if ($procs | Where-Object Name -eq 'choco.exe')     { $busy.Add('Chocolatey läuft') }
    if ($procs | Where-Object Name -eq 'MoUsoCoreWorker.exe') { $hint.Add('Update-Dienst (USO) aktiv') }
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
               (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    if ($pending) { $hint.Add('Neustart ausstehend') }
    $user = (Get-CimInstance Win32_ComputerSystem).UserName
    if ($user) { $hint.Add("angemeldet: $user") }
    [pscustomobject]@{ Busy = ($busy.Count -gt 0); Reasons = @($busy); Hints = @($hint); RebootPending = [bool]$pending; LoggedOnUser = $user }
}

function Get-DUInstallActivity {
    <#
    .SYNOPSIS  Prüft, ob auf den Zielen gerade eine Installation läuft (DomainUpdate-Worker, Windows Update,
               TiWorker, MSI, wusa, DISM, winget, Chocolatey) und ob ein Neustart aussteht.
    .EXAMPLE   Get-DUInstallActivity -ComputerName DESKTOP10,SRV-DB01 | Format-Table
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName, [pscredential]$Credential, [switch]$Quiet)
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:ActivityBlock -Credential $Credential) {
        if ($r.Ok) {
            $d = $r.Data
            $txt = if ($d.Busy) { "INSTALLATION LÄUFT: $($d.Reasons -join ', ')" } else { 'keine Installation aktiv' }
            if ($d.Hints) { $txt += " | $($d.Hints -join ', ')" }
            if (-not $Quiet) { Write-DULog "$($r.ComputerName) : Aktivität | $txt" $(if ($d.Busy) { 'WARN' } else { 'INFO' }) }
            [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = $true; Busy = [bool]$d.Busy; Reasons = ($d.Reasons -join ', ')
                               RebootPending = [bool]$d.RebootPending; LoggedOnUser = $d.LoggedOnUser; Message = $txt }
        }
        else {
            if (-not $Quiet) { Write-DULog "$($r.ComputerName) : Aktivität | FEHLER: $($r.Error)" 'ERROR' }
            [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = $false; Busy = $false; Reasons = ''; RebootPending = $false; LoggedOnUser = ''; Message = "FEHLER: $($r.Error)" }
        }
    }
}

# =============================================================================
# Update-Steuerung: zentral sperren, deinstallieren, Verlauf, Cache leeren
# =============================================================================
function Get-DUBlockFile {
    param([hashtable]$Config)
    $dir = if ($Config -and $Config._ConfigDir) { $Config._ConfigDir } else { Join-Path $script:ModuleRoot 'Config' }
    Join-Path $dir 'Blocked.json'
}
function Get-DUBlockedUpdate {
    <#
    .SYNOPSIS  Listet zentral gesperrte KBs und winget-Pakete (Config\Blocked.json).
    #>
    [CmdletBinding()]
    param([string]$ConfigPath)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $f = Get-DUBlockFile $cfg
    if (-not (Test-Path $f)) { return }
    foreach ($b in @(Read-DUJsonArray -Path $f)) { if ($b) { $b } }
}
function Block-DUUpdate {
    <#
    .SYNOPSIS  Sperrt ein KB oder winget-Paket zentral: es wird auf keinem Computer mehr installiert.
               Mit -ComputerName wird das Update dort zusätzlich in Windows Update ausgeblendet (IsHidden).
    .EXAMPLE   Block-DUUpdate -Id KB5034441 -Reason 'WinRE-Fehler 0x80070643'
    .EXAMPLE   Block-DUUpdate -Id Mozilla.Firefox -Type Winget -Reason 'Fachanwendung braucht ESR'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Id,
        [ValidateSet('WindowsUpdate', 'Winget')][string]$Type,
        [string]$Name, [string]$Reason,
        [string[]]$ComputerName,
        [string]$ConfigPath, [pscredential]$Credential
    )
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if (-not $Type) { $Type = if ($Id -match '^KB\d+$') { 'WindowsUpdate' } else { 'Winget' } }
    if ($Type -eq 'WindowsUpdate' -and $Id -notmatch '^KB\d+$') { throw "Für Windows Update bitte die KB-Nummer angeben (z. B. KB5034441), nicht '$Id'." }
    $f = Get-DUBlockFile $cfg
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($b in @(Get-DUBlockedUpdate -ConfigPath $ConfigPath)) { if ($b.Id -ne $Id) { $list.Add($b) } }
    $list.Add([pscustomobject]@{ Id = $Id; Type = $Type; Name = $Name; Reason = $Reason; BlockedBy = $env:USERNAME; BlockedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm') })
    ConvertTo-Json -InputObject @($list) -Depth 3 | Set-Content -Path $f -Encoding UTF8
    Write-DULog "Gesperrt: $Type $Id $(if ($Reason) { "($Reason)" })" 'OK'
    if ($ComputerName -and $Type -eq 'WindowsUpdate') {
        foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:HideBlock -ArgumentList $Id, $true -Credential $Credential) {
            Write-DULog "$($r.ComputerName) : Wartung | $(if ($r.Ok) { $r.Data } else { "FEHLER: $($r.Error)" })"
        }
    }
}
function Unblock-DUUpdate {
    <#
    .SYNOPSIS  Hebt eine zentrale Sperre auf (und blendet das Update mit -ComputerName dort wieder ein).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Id, [string[]]$ComputerName, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $f = Get-DUBlockFile $cfg
    $rest = @(Get-DUBlockedUpdate -ConfigPath $ConfigPath | Where-Object { $_.Id -ne $Id })
    ConvertTo-Json -InputObject $rest -Depth 3 | Set-Content -Path $f -Encoding UTF8
    Write-DULog "Sperre aufgehoben: $Id" 'OK'
    if ($ComputerName -and $Id -match '^KB\d+$') {
        foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:HideBlock -ArgumentList $Id, $false -Credential $Credential) {
            Write-DULog "$($r.ComputerName) : Wartung | $(if ($r.Ok) { $r.Data } else { "FEHLER: $($r.Error)" })"
        }
    }
}
$script:HideBlock = {
    param([string]$KB, [bool]$Hide)
    $num = $KB -replace '\D'
    $s = New-Object -ComObject Microsoft.Update.Session
    $res = $s.CreateUpdateSearcher().Search('IsInstalled=0')
    $n = 0
    foreach ($u in $res.Updates) { if (@($u.KBArticleIDs) -contains $num) { $u.IsHidden = $Hide; $n++ } }
    if ($n) { "$KB $(if ($Hide) { 'ausgeblendet' } else { 'wieder eingeblendet' }) ($n)" } else { "$KB wird dort nicht angeboten" }
}

# Führt ein Skript als einmalige SYSTEM-Aufgabe aus (wusa & Co. verweigern die Arbeit in WinRM-Sitzungen)
$script:SystemTaskBlock = {
    param([string]$ScriptText, [string]$Name, [int]$TimeoutMinutes, [string]$WorkDir)
    if (-not $WorkDir) { $WorkDir = 'C:\ProgramData\DomainUpdate' }
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    $ps1 = Join-Path $WorkDir "$Name.ps1"; $out = Join-Path $WorkDir "$Name.out.json"
    Remove-Item $out -Force -ErrorAction SilentlyContinue
    [IO.File]::WriteAllText($ps1, $ScriptText, (New-Object Text.UTF8Encoding($true)))
    $task = "DomainUpdate-$Name"
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$ps1`" -OutFile `"$out`""
    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $act -Principal $pri -Force | Out-Null
    Start-ScheduledTask -TaskName $task
    $end = (Get-Date).AddMinutes($TimeoutMinutes)
    do { Start-Sleep -Seconds 3 } while (-not (Test-Path $out) -and (Get-Date) -lt $end)
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $out) { Get-Content $out -Raw -Encoding UTF8 } else { '{"Result":"Zeitüberschreitung"}' }
}

$script:UninstallScript = @'
param([string]$OutFile)
$kb = '__KB__'; $num = $kb -replace '\D'
$r = [ordered]@{ KB = $kb; Method = ''; ExitCode = $null; Result = ''; RebootRequired = $false }
try {
    $hf = Get-HotFix -Id $kb -ErrorAction SilentlyContinue
    $p = Start-Process wusa.exe -ArgumentList "/uninstall /kb:$num /quiet /norestart" -Wait -PassThru
    $r.Method = 'wusa'; $r.ExitCode = $p.ExitCode
    switch ($p.ExitCode) {
        0       { $r.Result = 'Succeeded' }
        3010    { $r.Result = 'Succeeded'; $r.RebootRequired = $true }
        2359303 { $r.Result = 'nicht installiert' }
        default { $r.Result = "wusa Fehler $($p.ExitCode)" }
    }
    if ($r.Result -notlike 'Succeeded*' -and $r.Result -ne 'nicht installiert' -or ($r.Result -eq 'nicht installiert' -and $hf)) {
        $pkg = @(Get-WindowsPackage -Online | Where-Object { $_.PackageName -match "KB$num" -and $_.PackageState -eq 'Installed' })
        if ($pkg) {
            foreach ($x in $pkg) { Remove-WindowsPackage -Online -PackageName $x.PackageName -NoRestart -ErrorAction Stop | Out-Null }
            $r.Method = 'DISM'; $r.Result = 'Succeeded'; $r.RebootRequired = $true
        }
        elseif ($hf) { $r.Result += ' (kumulatives Update? Nur über Einstellungen > Update-Verlauf oder DISM-Paketnamen entfernbar)' }
    }
}
catch { $r.Result = "Fehler: $($_.Exception.Message)" }
$r | ConvertTo-Json | Set-Content -Path $OutFile -Encoding UTF8
'@

function Uninstall-DUUpdate {
    <#
    .SYNOPSIS  Deinstalliert ein Windows-Update (KB) auf den Zielen (wusa, ersatzweise DISM). Kein automatischer Neustart.
    .EXAMPLE   Uninstall-DUUpdate -ComputerName DESKTOP10 -KB KB5048667
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]]$ComputerName, [Parameter(Mandatory)][ValidatePattern('^KB\d+$')][string]$KB,
          [switch]$AlsoBlock, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "$KB deinstallieren")) { return }
    if ($AlsoBlock) { Block-DUUpdate -Id $KB -Type WindowsUpdate -Reason 'deinstalliert' -ConfigPath $ConfigPath }
    $text = $script:UninstallScript.Replace('__KB__', $KB)
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:SystemTaskBlock -Credential $Credential `
                    -ArgumentList $text, 'Uninstall', 30, $cfg.Execution.WorkDir) {
        $d = if ($r.Ok) { $r.Data | ConvertFrom-Json } else { $null }
        $txt = if ($d) { "$KB deinstallieren: $($d.Result)$(if ($d.Method) { " [$($d.Method)]" })$(if ($d.RebootRequired) { ', Neustart nötig' })" } else { "FEHLER: $($r.Error)" }
        Write-DULog "$($r.ComputerName) : Wartung | $txt" $(if ($d -and $d.Result -like 'Succeeded*') { 'OK' } else { 'WARN' })
        [pscustomobject]@{ ComputerName = $r.ComputerName; KB = $KB; Result = if ($d) { $d.Result } else { $r.Error }; RebootRequired = [bool]($d -and $d.RebootRequired) }
    }
}

$script:HistoryBlock = {
    param([int]$Max, [string]$WorkDir)
    $ops = @{ 1 = 'Installation'; 2 = 'Deinstallation'; 3 = 'Sonstiges' }
    $res = @{ 0 = 'NotStarted'; 1 = 'InProgress'; 2 = 'Succeeded'; 3 = 'SucceededWithErrors'; 4 = 'Failed'; 5 = 'Aborted' }
    $s = New-Object -ComObject Microsoft.Update.Session
    $se = $s.CreateUpdateSearcher()
    $n = $se.GetTotalHistoryCount()
    if ($n -gt 0) {
        foreach ($h in $se.QueryHistory(0, [math]::Min($n, $Max))) {
            if (-not $h.Title) { continue }
            [pscustomobject]@{ Date = $h.Date.ToLocalTime().ToString('yyyy-MM-dd HH:mm'); Source = 'Windows Update'; Title = $h.Title
                KB = if ($h.Title -match '(KB\d+)') { $Matches[1] } else { '' }; Operation = $ops[[int]$h.Operation]
                Result = $res[[int]$h.ResultCode]; HResult = if ($h.HResult) { '0x{0:X8}' -f $h.HResult } else { '' } }
        }
    }
    # winget/choco aus den letzten DomainUpdate-Ergebnissen
    foreach ($f in 'result.json', 'result-scheduled.json') {
        $p = Join-Path $WorkDir $f
        if (-not (Test-Path $p)) { continue }
        $d = Get-Content $p -Raw | ConvertFrom-Json
        foreach ($x in @($d.Winget.Packages) + @($d.Chocolatey.Packages)) {
            if ($x -and $x.Action -in 'Upgrade', 'Install' -and $x.Result) {
                [pscustomobject]@{ Date = ([datetime]$d.EndTime).ToString('yyyy-MM-dd HH:mm'); Source = 'DomainUpdate'; Title = "$($x.Name) $($x.Version) -> $($x.Available)"
                    KB = $x.Id; Operation = $x.Action; Result = $x.Result; HResult = '' }
            }
        }
    }
}
function Get-DUUpdateHistory {
    <#
    .SYNOPSIS  Update-Verlauf je Computer (Windows Update + von DomainUpdate installierte Pakete).
    .EXAMPLE   Get-DUUpdateHistory -ComputerName DESKTOP10 -Max 50 | Out-GridView
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName, [int]$Max = 100, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:HistoryBlock -ArgumentList $Max, $cfg.Execution.WorkDir -Credential $Credential) {
        if (-not $r.Ok) { Write-DULog "$($r.ComputerName) : Wartung | Verlauf FEHLER: $($r.Error)" 'ERROR'; continue }
        $rows = @($r.Data | Where-Object { $_ -and $_.Title } | Sort-Object Date -Descending)
        Write-DULog "$($r.ComputerName) : Wartung | Verlauf: $($rows.Count) Einträge, davon $(@($rows | Where-Object Result -in 'Failed', 'Aborted').Count) fehlgeschlagen"
        foreach ($x in $rows) {
            [pscustomobject]@{ ComputerName = ($r.ComputerName -split '\.')[0]; Date = $x.Date; Source = $x.Source; Title = $x.Title; KB = $x.KB
                               Operation = $x.Operation; Result = $x.Result; HResult = $x.HResult }
        }
    }
}

$script:ResetCacheBlock = {
    param([bool]$Force)
    try { if (-not $Force -and (New-Object -ComObject Microsoft.Update.Installer).IsBusy) { return 'abgebrochen: Windows Update installiert gerade (mit -Force trotzdem)' } } catch { }
    $svc = 'wuauserv', 'bits', 'cryptsvc', 'UsoSvc'
    $log = New-Object System.Collections.Generic.List[string]
    foreach ($s in $svc) { Stop-Service -Name $s -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    foreach ($p in "$env:SystemRoot\SoftwareDistribution", "$env:SystemRoot\System32\catroot2") {
        Get-ChildItem (Split-Path $p) -Directory -Filter "$(Split-Path $p -Leaf).old-*" -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        try { Rename-Item $p "$(Split-Path $p -Leaf).old-$stamp" -ErrorAction Stop; $log.Add("$(Split-Path $p -Leaf) geleert") }
        catch { $log.Add("$(Split-Path $p -Leaf) nicht umbenannt: $($_.Exception.Message)") }
    }
    foreach ($s in $svc) { Start-Service -Name $s -ErrorAction SilentlyContinue }
    $log -join ', '
}
function Reset-DUUpdateCache {
    <#
    .SYNOPSIS  Reparatur für hängende Clients: Update-Dienste stoppen, SoftwareDistribution und catroot2 leeren, Dienste starten.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]]$ComputerName, [switch]$Force, [pscredential]$Credential)
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), 'Windows-Update-Cache leeren')) { return }
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:ResetCacheBlock -ArgumentList ([bool]$Force) -Credential $Credential) {
        $txt = if ($r.Ok) { "Cache: $($r.Data)" } else { "Cache FEHLER: $($r.Error)" }
        Write-DULog "$($r.ComputerName) : Wartung | $txt" $(if ($r.Ok) { 'OK' } else { 'ERROR' })
        [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = $r.Ok; Message = $txt }
    }
}

# =============================================================================
# Stufe 2: Priorisierung nach Schwachstellen (CISA KEV + FIRST EPSS)
# =============================================================================
function Get-DUVulnCacheDir {
    param([hashtable]$Config)
    $d = if ($Config.Vulnerability.CachePath) { $Config.Vulnerability.CachePath } else { Join-Path (Split-Path $Config.Reporting.OutputPath) 'Cache' }
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    $d
}
function Invoke-DUWeb {
    param([string]$Uri, [hashtable]$Config)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $p = @{ Uri = $Uri; UseBasicParsing = $true; TimeoutSec = 60; ErrorAction = 'Stop'; UserAgent = 'DomainUpdate' }
    if ($Config.Vulnerability.Proxy) { $p.Proxy = $Config.Vulnerability.Proxy; $p.ProxyUseDefaultCredentials = $true }
    Invoke-RestMethod @p
}
function Update-DUVulnFeed {
    <#
    .SYNOPSIS  Lädt den CISA-KEV-Katalog (aktiv ausgenutzte Schwachstellen) in den lokalen Cache.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath, [switch]$Force, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $f = Join-Path (Get-DUVulnCacheDir $cfg) 'kev.json'
    if (-not $Force -and (Test-Path $f) -and (Get-Item $f).LastWriteTime -gt (Get-Date).AddHours(-20)) { return Get-Item $f }
    $url = if ($cfg.Vulnerability.KevUrl) { $cfg.Vulnerability.KevUrl } else { 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' }
    $kev = Invoke-DUWeb -Uri $url -Config $cfg
    $kev | ConvertTo-Json -Depth 5 -Compress | Set-Content -Path $f -Encoding UTF8
    Write-DULog "KEV-Katalog aktualisiert: $(@($kev.vulnerabilities).Count) Einträge (Stand $($kev.dateReleased))." 'OK'
    Get-Item $f
}
function Get-DUEpss {
    # EPSS-Werte je CVE (Cache 1 Tag, Abfrage in Paketen zu 50)
    param([string[]]$Cve, [hashtable]$Config)
    $f = Join-Path (Get-DUVulnCacheDir $Config) 'epss.json'
    $cache = @{}
    if (Test-Path $f) { (Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $cache[$_.Name] = $_.Value } }
    $today = Get-Date -Format 'yyyy-MM-dd'
    $need = @($Cve | Where-Object { $_ } | Sort-Object -Unique | Where-Object { -not $cache.ContainsKey($_) -or $cache[$_].fetched -ne $today })
    $base = if ($Config.Vulnerability.EpssUrl) { $Config.Vulnerability.EpssUrl } else { 'https://api.first.org/data/v1/epss' }
    for ($i = 0; $i -lt $need.Count; $i += 50) {
        $chunk = $need[$i..([math]::Min($i + 49, $need.Count - 1))]
        $r = Invoke-DUWeb -Uri "$($base)?cve=$($chunk -join ',')&limit=100" -Config $Config
        foreach ($c in $chunk) { $cache[$c] = [pscustomobject]@{ epss = 0.0; percentile = 0.0; fetched = $today } }
        foreach ($d in @($r.data)) { $cache[$d.cve] = [pscustomobject]@{ epss = [double]$d.epss; percentile = [double]$d.percentile; fetched = $today } }
    }
    if ($need) { [pscustomobject]$cache | ConvertTo-Json -Depth 3 -Compress | Set-Content -Path $f -Encoding UTF8 }
    $cache
}
function Add-DUVulnPriority {
    <#
    .SYNOPSIS  Ergänzt Detailzeilen um KEV, EPSS und Priorität (P1 Sofort / P2 Hoch / P3 Mittel / P4 Niedrig).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Details, [hashtable]$Config)
    if (-not $Config) { $Config = Import-DUConfig }
    $v = $Config.Vulnerability
    $epssHigh = if ($v.EpssHigh) { [double]$v.EpssHigh } else { 0.1 }
    $kevMap = @{}; $kevList = @()
    try {
        $kf = Update-DUVulnFeed -Config $Config
        $kevList = @((Get-Content $kf -Raw -Encoding UTF8 | ConvertFrom-Json).vulnerabilities)
        foreach ($k in $kevList) { $kevMap[$k.cveID] = $k }
    }
    catch { Write-DULog "KEV-Katalog nicht abrufbar: $($_.Exception.Message) (Proxy? Vulnerability.Proxy setzen)" 'WARN' }
    $allCves = @($Details | ForEach-Object { ([string]$_.CVEs) -split '[,; ]+' } | Where-Object { $_ -match '^CVE-' })
    $epss = @{}
    if ($v.UseEpss -ne $false -and $allCves) {
        try { $epss = Get-DUEpss -Cve $allCves -Config $Config } catch { Write-DULog "EPSS nicht abrufbar: $($_.Exception.Message)" 'WARN' }
    }
    $rank = @{ Critical = 3; Important = 2; Moderate = 1; Low = 0 }
    foreach ($d in $Details) {
        $cves = @(([string]$d.CVEs) -split '[,; ]+' | Where-Object { $_ -match '^CVE-' })
        $kev = @($cves | Where-Object { $kevMap.ContainsKey($_) })
        $maxE = 0.0; foreach ($c in $cves) { if ($epss.ContainsKey($c) -and [double]$epss[$c].epss -gt $maxE) { $maxE = [double]$epss[$c].epss } }
        $note = ''
        if ($kev) {
            $due = @($kev | ForEach-Object { $kevMap[$_].dueDate } | Sort-Object)[0]
            $rw = @($kev | Where-Object { $kevMap[$_].knownRansomwareCampaignUse -eq 'Known' })
            $note = "KEV: $($kev -join ', ') (CISA-Frist $due)$(if ($rw) { ', Ransomware' })"
        }
        elseif ($d.Type -ne 'WindowsUpdate' -and $kevList) {
            # Heuristik für Third-Party: gibt es aktiv ausgenutzte Lücken in diesem Produkt (letzte 12 Monate)?
            $hay = "$($d.Name) $($d.Id)".ToLower()
            $since = (Get-Date).AddMonths(-12).ToString('yyyy-MM-dd')
            $words = @($hay -split '[^a-z0-9+]+' | Where-Object { $_.Length -ge 3 })
            $hits = @($kevList | Where-Object { $_.dateAdded -ge $since -and $_.vendorProject.Length -ge 3 -and $hay.Contains($_.vendorProject.ToLower()) } | Where-Object {
                $pw = @($_.product.ToLower() -split '[^a-z0-9+]+' | Where-Object { $_.Length -ge 3 -and $_ -ne 'microsoft' })
                [bool]($pw | Where-Object { $x = $_; $words | Where-Object { $_ -eq $x -or ($_.Length -ge 5 -and $x.Length -ge 5 -and $_.Substring(0, 5) -eq $x.Substring(0, 5)) } })
            })
            if ($hits) { $note = "Produkt mit $($hits.Count) aktiv ausgenutzten Lücken (KEV, 12 Mon.), z. B. $($hits[0].cveID)" }
        }
        $sev = [int]$rank[[string]$d.Severity]
        $prio = if ($kev) { 'P1 Sofort' }
                elseif ($note -or $maxE -ge $epssHigh -or $sev -ge 3) { 'P2 Hoch' }
                elseif ($sev -ge 2 -or $maxE -ge 0.01) { 'P3 Mittel' }
                else { 'P4 Niedrig' }
        foreach ($p in @{ KEV = ($kev -join ','); EPSS = [math]::Round($maxE, 4); Priority = $prio; VulnNote = $note }.GetEnumerator()) {
            $d | Add-Member -NotePropertyName $p.Key -NotePropertyValue $p.Value -Force
        }
    }
    $n1 = @($Details | Where-Object Priority -eq 'P1 Sofort').Count
    if ($n1) { Write-DULog "Priorisierung: $n1 Updates/Pakete schließen aktiv ausgenutzte Lücken (KEV) -> P1 Sofort." 'WARN' }
}

# =============================================================================
# Wake-on-LAN
# =============================================================================
function Get-DUMacCache {
    param([hashtable]$Config)
    $f = Join-Path (Get-DUVulnCacheDir $Config) 'mac.json'
    $m = @{}
    if (Test-Path $f) {
        try { (Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $m[$_.Name] = @($_.Value) } }
        catch { Write-DULog "MAC-Tabelle $f nicht lesbar: $($_.Exception.Message)" 'WARN' }
    }
    $m
}
function Write-DUMacCache {
    param([hashtable]$Config, [hashtable]$Table)
    $dir = Get-DUVulnCacheDir $Config
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $o = [ordered]@{}
    foreach ($k in ($Table.Keys | Sort-Object)) { if (@($Table[$k]).Count) { $o[$k] = @($Table[$k]) } }
    [pscustomobject]$o | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $dir 'mac.json') -Encoding UTF8
}
function ConvertTo-DUMac {
    param([string]$Mac)
    $hex = ($Mac -replace '[^0-9A-Fa-f]').ToUpper()
    if ($hex.Length -ne 12) { return $null }
    ($hex -split '(..)' | Where-Object { $_ }) -join '-'
}
function Save-DUMacAddress {
    # Merkt sich MAC/IP je Computer (aus Worker-Ergebnissen/Systemdetails). Manuelle Einträge bleiben erhalten.
    param([hashtable]$Config, [string]$ComputerName, [object[]]$Nics, [string]$Source = 'Scan')
    if (-not $Nics) { return }
    $m = Get-DUMacCache $Config
    $key = ($ComputerName -split '\.')[0].ToUpper()
    $keep = @($m[$key] | Where-Object { $_ -and $_.Source -eq 'Manuell' })
    $now = (Get-Date).ToString('s')
    $new = @($Nics | Where-Object { $_.Mac } | ForEach-Object {
        $mac = ConvertTo-DUMac $_.Mac
        if ($mac -and -not ($keep | Where-Object { (ConvertTo-DUMac $_.Mac) -eq $mac })) {
            [pscustomobject]@{ Mac = $mac; IP = [string]$_.IP; Prefix = [int]$_.Prefix; Source = $Source; Updated = $now; Note = '' }
        }
    })
    $m[$key] = @($keep) + @($new)
    Write-DUMacCache $Config $m
}

function Get-DUMacTable {
    <#
    .SYNOPSIS  Zeigt die MAC-Tabelle für Aufwecken (WoL) / Neustart: aus Scans, Systemdetails, DHCP und manuellen Einträgen.
    .PARAMETER IncludeDhcp  Zusätzlich Leases vom DHCP-Server (WakeOnLan.DhcpServer oder -DhcpServer) einlesen und speichern.
    .EXAMPLE   Get-DUMacTable | Format-Table
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [switch]$IncludeDhcp, [string]$DhcpServer, [string]$ConfigPath, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if ($IncludeDhcp) { Update-DUMacTableFromDhcp -Config $cfg -DhcpServer $DhcpServer | Out-Null }
    $m = Get-DUMacCache $cfg
    $filter = @($ComputerName | Where-Object { $_ } | ForEach-Object { ($_ -split '\.')[0].ToUpper() })
    foreach ($k in ($m.Keys | Sort-Object)) {
        if ($filter -and $k -notin $filter) { continue }
        foreach ($e in @($m[$k])) {
            if (-not $e) { continue }
            [pscustomobject]@{ ComputerName = $k; Mac = ConvertTo-DUMac $e.Mac; IP = [string]$e.IP; Prefix = [int]$e.Prefix
                               Source = $(if ($e.Source) { $e.Source } else { 'Scan' }); Updated = $(if ($e.Updated -is [datetime]) { $e.Updated.ToString('yyyy-MM-dd HH:mm') } else { ([string]$e.Updated -replace 'T', ' ') -replace '(\d\d:\d\d):\d\d$', '$1' }); Note = [string]$e.Note }
        }
    }
}

# DHCP-Leases lesen: lokal mit RSAT-Modul, sonst direkt auf dem DHCP-Server per WinRM (dort ist das Modul immer vorhanden)
$script:DhcpLeaseBlock = {
    param([string]$Server)
    Import-Module DhcpServer -ErrorAction Stop
    $p = @{}; if ($Server) { $p.ComputerName = $Server }
    foreach ($sc in @(Get-DhcpServerv4Scope @p -ErrorAction Stop)) {
        $pre = 24
        try { $pre = ((([Net.IPAddress][string]$sc.SubnetMask).GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2) }) -join '').Replace('0', '').Length } catch { }
        foreach ($l in @(Get-DhcpServerv4Lease @p -ScopeId $sc.ScopeId -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{ HostName = [string]$l.HostName; ClientId = [string]$l.ClientId; IPAddress = [string]$l.IPAddress; Prefix = $pre }
        }
        foreach ($r in @(Get-DhcpServerv4Reservation @p -ScopeId $sc.ScopeId -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{ HostName = [string]$r.Name; ClientId = [string]$r.ClientId; IPAddress = [string]$r.IPAddress; Prefix = $pre }
        }
    }
}
function Get-DUDhcpLeaseNetsh {
    # Ohne DhcpServer-Modul: Leases über netsh dhcp lesen (Teil der DHCP-Rolle, sprachunabhängig per Muster geparst)
    param([string]$Server)
    $srv = if ($Server -and -not (Test-DUIsLocal $Server)) { "\\$Server" } else { '' }
    $scopes = @(& netsh.exe dhcp server $srv show scope 2>&1 | ForEach-Object { [string]$_ } |
                ForEach-Object { if ($_ -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})\s*-') { [pscustomobject]@{ Scope = $Matches[1]; Mask = $Matches[2] } } })
    if (-not $scopes) { throw 'netsh dhcp lieferte keine Bereiche (kein DHCP-Server oder keine Rechte).' }
    foreach ($sc in $scopes) {
        $pre = ((([Net.IPAddress]$sc.Mask).GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2) }) -join '').Replace('0', '').Length
        foreach ($l in @(& netsh.exe dhcp server $srv scope $sc.Scope show clients 1 2>&1 | ForEach-Object { [string]$_ })) {
            if ($l -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*\d{1,3}(?:\.\d{1,3}){3}\s*-\s*((?:[0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2})\b.*?\s(\S+)\s*$') {
                $name = $Matches[3]; if ($name -match '^-?[A-Z]-?$|^-+$') { $name = '' }
                [pscustomobject]@{ HostName = $name; ClientId = $Matches[2]; IPAddress = $Matches[1]; Prefix = $pre }
            }
        }
    }
}
function Get-DUDhcpLease {
    # Reihenfolge: auf dem DHCP-System zuerst netsh dhcp, erst danach DhcpServer-Modul / RSAT
    param([Parameter(Mandatory)][string]$DhcpServer, [pscredential]$Credential)
    $errs = @()
    $isLocal = Test-DUIsLocal $DhcpServer
    if ($isLocal -and -not (Get-Service -Name DHCPServer -ErrorAction SilentlyContinue)) {
        throw ("Auf diesem Rechner ($env:COMPUTERNAME) läuft kein Windows-DHCP-Server. Bitte den Namen des DHCP-Servers angeben " +
               "(meist ein Domänencontroller). Vergibt ein Router/eine Firewall die Adressen: MAC-Adressen per Netzwerk (ARP) oder 'Von Angehakten abfragen' holen.")
    }
    # 1) netsh dhcp (lokal bzw. entfernt über RPC) - braucht keine RSAT-Tools
    try { $nl = @(Get-DUDhcpLeaseNetsh $DhcpServer); if ($nl) { Write-DULog "DHCP: $($nl.Count) Leases über netsh dhcp gelesen."; return $nl } }
    catch { $errs += "netsh: $($_.Exception.Message)" }
    # 2) entfernt: direkt auf dem DHCP-Server per WinRM (dort ist das Modul mit der Rolle vorhanden)
    if (-not $isLocal) {
        if (Get-Module -ListAvailable -Name DhcpServer) {
            try { return @(& $script:DhcpLeaseBlock $DhcpServer) } catch { $errs += "DhcpServer-Modul: $($_.Exception.Message)" }
        }
        Write-DULog "DHCP: frage die Leases direkt auf $DhcpServer ab (WinRM) ..."
        $r = @(Invoke-DUOnTargets -ComputerName $DhcpServer -ScriptBlock $script:DhcpLeaseBlock -ArgumentList '' -Credential $Credential)[0]
        if ($r.Ok) { return @($r.Data) }
        $errs += "WinRM auf ${DhcpServer}: $($r.Error)"
    }
    else {
        # 3) lokal: DhcpServer-Modul, fehlt es -> RSAT-DHCP nachinstallieren (ohne Neustart)
        if (-not (Get-Module -ListAvailable -Name DhcpServer) -and (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue)) {
            Write-DULog 'DHCP: netsh ging nicht, installiere RSAT-DHCP (einmalig, ohne Neustart) ...'
            try { Install-WindowsFeature RSAT-DHCP -ErrorAction Stop | Out-Null } catch { $errs += "RSAT-DHCP-Installation: $($_.Exception.Message)" }
        }
        if (Get-Module -ListAvailable -Name DhcpServer) {
            try { return @(& $script:DhcpLeaseBlock '') } catch { $errs += "DhcpServer-Modul: $($_.Exception.Message)" }
        }
    }
    throw ("DHCP-Leases von $DhcpServer konnten nicht gelesen werden ($($errs -join '; ')).`n`nMöglichkeiten:`n" +
           "- RSAT-Tools installieren (Menü Hilfe bzw. Einrichtung\RSAT-Installieren.cmd)`n- oder WinRM auf dem DHCP-Server erlauben`n" +
           "- oder MAC-Adressen per Netzwerk (ARP) bzw. 'Von Angehakten abfragen' holen.")
}

function Update-DUMacTableFromNeighbor {
    <#
    .SYNOPSIS  Ermittelt MAC-Adressen ohne DHCP-Modul und ohne WinRM: Name -> IP (DNS), kurzer Ping, dann ARP-Tabelle
               dieses Servers. Funktioniert nur für Rechner im selben Subnetz, die gerade eingeschaltet sind.
    .EXAMPLE   Update-DUMacTableFromNeighbor -ComputerName (Get-DUTargetComputer).DNSHostName
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName, [hashtable]$Config)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $m = Get-DUMacCache $cfg
    $now = (Get-Date).ToString('s'); $n = 0; $miss = @()
    $ips = @{}
    foreach ($c in ($ComputerName | Where-Object { $_ } | Sort-Object -Unique)) {
        try { $ip = @([Net.Dns]::GetHostAddresses($c) | Where-Object AddressFamily -eq 'InterNetwork')[0] } catch { $ip = $null }
        if ($ip) { $ips[$c] = $ip.ToString() } else { $miss += "$c (DNS)" }
    }
    # Ping parallel anstoßen, damit die ARP-Einträge entstehen
    $pings = @(foreach ($c in $ips.Keys) { $pg = New-Object Net.NetworkInformation.Ping; [pscustomobject]@{ C = $c; P = $pg; T = $pg.SendPingAsync($ips[$c], 1000) } })
    foreach ($x in $pings) { try { [void]$x.T.Wait(1500) } catch { }; $x.P.Dispose() }
    $nb = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00-00-00-00-00-00|FF-FF-FF-FF-FF-FF)$' })
    foreach ($c in $ips.Keys) {
        $hit = $nb | Where-Object IPAddress -eq $ips[$c] | Select-Object -First 1
        $mac = if ($hit) { ConvertTo-DUMac $hit.LinkLayerAddress }
        if (-not $mac) { $miss += "$c ($($ips[$c]): keine Antwort oder anderes Subnetz)"; continue }
        $key = ($c -split '\.')[0].ToUpper()
        if (@($m[$key] | Where-Object { $_ -and $_.Source -eq 'Manuell' -and (ConvertTo-DUMac $_.Mac) -eq $mac })) { $n++; continue }
        $pre = 24
        try { $pre = [int](Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $hit.InterfaceIndex -ErrorAction Stop | Select-Object -First 1).PrefixLength } catch { }
        $m[$key] = @($m[$key] | Where-Object { $_ -and (ConvertTo-DUMac $_.Mac) -ne $mac }) + [pscustomobject]@{ Mac = $mac; IP = $ips[$c]; Prefix = $pre; Source = 'ARP'; Updated = $now; Note = '' }
        $n++
    }
    Write-DUMacCache $cfg $m
    Write-DULog "MAC-Tabelle: $n Adressen per Netzwerk (ARP) ermittelt$(if ($miss) { "; nicht gefunden: $($miss -join ', ')" })." $(if ($miss) { 'WARN' } else { 'OK' })
    [pscustomobject]@{ Found = $n; Missing = $miss }
}

function Update-DUMacTableFromDhcp {
    <#
    .SYNOPSIS  Übernimmt MAC/IP aller DHCP-Leases und Reservierungen. Mit RSAT-DHCP-Modul direkt, sonst per WinRM
               auf dem DHCP-Server selbst (kein RSAT nötig).
    #>
    [CmdletBinding()]
    param([string]$DhcpServer, [hashtable]$Config, [pscredential]$Credential)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    if (-not $DhcpServer) { $DhcpServer = $cfg.WakeOnLan.DhcpServer }
    if (-not $DhcpServer) { throw 'Kein DHCP-Server angegeben (-DhcpServer oder WakeOnLan.DhcpServer in der Konfiguration).' }
    $leases = @(Get-DUDhcpLease -DhcpServer $DhcpServer -Credential $Credential)
    $m = Get-DUMacCache $cfg
    $now = (Get-Date).ToString('s'); $n = 0
    foreach ($l in $leases) {
        if (-not $l.HostName) { continue }
        $key = ($l.HostName -split '\.')[0].ToUpper()
        $mac = ConvertTo-DUMac $l.ClientId
        if (-not $mac) { continue }
        $list = @($m[$key] | Where-Object { $_ -and (ConvertTo-DUMac $_.Mac) -ne $mac })
        $old = @($m[$key] | Where-Object { $_ -and (ConvertTo-DUMac $_.Mac) -eq $mac -and $_.Source -eq 'Manuell' })
        if ($old) { $list += $old } else { $list += [pscustomobject]@{ Mac = $mac; IP = [string]$l.IPAddress; Prefix = [int]$l.Prefix; Source = 'DHCP'; Updated = $now; Note = '' } }
        $m[$key] = $list; $n++
    }
    Write-DUMacCache $cfg $m
    Write-DULog "MAC-Tabelle: $n Einträge vom DHCP-Server $DhcpServer übernommen."
    $n
}

function Set-DUMacEntry {
    <#
    .SYNOPSIS  Trägt eine MAC-Adresse manuell ein (wird von Scans nicht überschrieben).
    .EXAMPLE   Set-DUMacEntry -ComputerName DESKTOP10 -Mac 00-11-22-33-44-55 -IP 192.168.1.70 -Prefix 24
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][string]$Mac, [string]$IP, [int]$Prefix = 24, [string]$Note, [switch]$ReplaceAll, [hashtable]$Config)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $norm = ConvertTo-DUMac $Mac
    if (-not $norm) { throw "Ungültige MAC-Adresse '$Mac' (12 Hex-Zeichen, z. B. 00-11-22-33-44-55)." }
    if ($IP -and -not ($IP -as [Net.IPAddress])) { throw "Ungültige IP-Adresse '$IP'." }
    $m = Get-DUMacCache $cfg
    $key = ($ComputerName -split '\.')[0].ToUpper()
    $list = if ($ReplaceAll) { @() } else { @($m[$key] | Where-Object { $_ -and (ConvertTo-DUMac $_.Mac) -ne $norm }) }
    $m[$key] = @($list) + [pscustomobject]@{ Mac = $norm; IP = [string]$IP; Prefix = $Prefix; Source = 'Manuell'; Updated = (Get-Date).ToString('s'); Note = [string]$Note }
    Write-DUMacCache $cfg $m
    Write-DULog "$key : WakeOnLan | MAC $norm manuell eingetragen$(if ($IP) { " ($IP/$Prefix)" })"
}

function Remove-DUMacEntry {
    <#
    .SYNOPSIS  Entfernt MAC-Einträge eines Computers (alle oder nur -Mac).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]]$ComputerName, [string]$Mac, [hashtable]$Config)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $m = Get-DUMacCache $cfg
    $norm = if ($Mac) { ConvertTo-DUMac $Mac }
    foreach ($c in $ComputerName) {
        $key = ($c -split '\.')[0].ToUpper()
        if (-not $m.ContainsKey($key)) { continue }
        if (-not $PSCmdlet.ShouldProcess($key, "MAC-Eintrag $(if ($norm) { $norm } else { 'alle' }) entfernen")) { continue }
        if ($norm) { $m[$key] = @($m[$key] | Where-Object { (ConvertTo-DUMac $_.Mac) -ne $norm }) } else { $m.Remove($key) }
        Write-DULog "$key : WakeOnLan | MAC-Eintrag $(if ($norm) { $norm } else { '(alle)' }) entfernt"
    }
    Write-DUMacCache $cfg $m
}

function Save-DUMacTable {
    <#
    .SYNOPSIS  Ersetzt die komplette MAC-Tabelle (z. B. aus der GUI-Bearbeitung). Zeilen: ComputerName, Mac, IP, Prefix, Source, Note.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows, [hashtable]$Config)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $old = @(Get-DUMacTable -Config $cfg)
    $m = @{}; $now = (Get-Date).ToString('s'); $bad = @()
    foreach ($r in $Rows) {
        if (-not $r.ComputerName -and -not $r.Mac) { continue }
        $mac = ConvertTo-DUMac ([string]$r.Mac)
        if (-not $r.ComputerName -or -not $mac) { $bad += "$($r.ComputerName) $($r.Mac)"; continue }
        $key = ([string]$r.ComputerName -split '\.')[0].ToUpper().Trim()
        $prev = $old | Where-Object { $_.ComputerName -eq $key -and $_.Mac -eq $mac } | Select-Object -First 1
        $changed = -not $prev -or $prev.IP -ne [string]$r.IP -or [int]$prev.Prefix -ne [int]$r.Prefix -or $prev.Note -ne [string]$r.Note
        $src = if ($changed) { 'Manuell' } elseif ($r.Source) { [string]$r.Source } else { 'Manuell' }
        $upd = if ($changed -or -not $prev) { $now } else { ([string]$prev.Updated -replace ' ', 'T') }
        $pre = if ([int]$r.Prefix -gt 0) { [int]$r.Prefix } else { 24 }
        $m[$key] = @($m[$key] | Where-Object { $_ }) + [pscustomobject]@{ Mac = $mac; IP = [string]$r.IP; Prefix = $pre; Source = $src; Updated = $upd; Note = [string]$r.Note }
    }
    if ($bad) { throw "Ungültige Zeilen (Name oder MAC fehlt/ungültig): $($bad -join '; ')" }
    Write-DUMacCache $cfg $m
    Write-DULog "MAC-Tabelle gespeichert ($(@($m.Keys).Count) Computer)." 'OK'
}

function Export-DUMacTable {
    <#
    .SYNOPSIS  Exportiert die MAC-Tabelle als CSV (Semikolon, für Excel).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [hashtable]$Config)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $rows = @(Get-DUMacTable -Config $cfg)
    $rows | Export-Csv -Path $Path -Delimiter ';' -NoTypeInformation -Encoding UTF8
    Write-DULog "MAC-Tabelle exportiert: $Path ($($rows.Count) Einträge)."
    Get-Item $Path
}

function Import-DUMacTable {
    <#
    .SYNOPSIS  Importiert eine MAC-Tabelle aus CSV (Spalten ComputerName;Mac;IP;Prefix;Note - Trennzeichen ; oder ,).
               Importierte Einträge gelten als manuell.
    .PARAMETER Replace  Vorhandene Tabelle vorher leeren.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [switch]$Replace, [hashtable]$Config)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $first = Get-Content $Path -TotalCount 1 -Encoding UTF8
    $delim = if ($first -match ';') { ';' } else { ',' }
    $rows = @(Import-Csv -Path $Path -Delimiter $delim -Encoding UTF8)
    $m = if ($Replace) { @{} } else { Get-DUMacCache $cfg }
    $now = (Get-Date).ToString('s'); $n = 0; $bad = 0
    foreach ($r in $rows) {
        $name = [string]$(if ($r.ComputerName) { $r.ComputerName } elseif ($r.Computer) { $r.Computer } else { $r.Name })
        $mac = ConvertTo-DUMac ([string]$(if ($r.Mac) { $r.Mac } else { $r.MacAddress }))
        if (-not $name -or -not $mac) { $bad++; continue }
        $key = ($name -split '\.')[0].ToUpper()
        $pre = if ([int]$r.Prefix -gt 0) { [int]$r.Prefix } else { 24 }
        $m[$key] = @($m[$key] | Where-Object { $_ -and (ConvertTo-DUMac $_.Mac) -ne $mac }) +
                   [pscustomobject]@{ Mac = $mac; IP = [string]$r.IP; Prefix = $pre; Source = 'Manuell'; Updated = $now; Note = [string]$r.Note }
        $n++
    }
    Write-DUMacCache $cfg $m
    Write-DULog "MAC-Tabelle: $n Einträge importiert$(if ($bad) { ", $bad Zeilen übersprungen (Name/MAC fehlt)" })."
    [pscustomobject]@{ Imported = $n; Skipped = $bad }
}
function Send-DUWakeOnLan {
    <#
    .SYNOPSIS  Weckt Computer per Wake-on-LAN (Magic Packet). MAC-Adressen kommen aus früheren Läufen, dem DHCP-Server oder -MacAddress.
    .EXAMPLE   Send-DUWakeOnLan -ComputerName DESKTOP10,WSCLIENT
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [string[]]$MacAddress, [string]$ConfigPath, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $w = $cfg.WakeOnLan
    $cache = Get-DUMacCache $cfg
    $jobs = [System.Collections.Generic.List[object]]::new()
    foreach ($m in @($MacAddress)) { if ($m) { $jobs.Add([pscustomobject]@{ Name = $m; Mac = $m; IP = ''; Prefix = 0 }) } }
    $leases = $null
    foreach ($c in @($ComputerName)) {
        if (-not $c) { continue }
        $short = ($c -split '\.')[0].ToUpper()
        $nics = @($cache[$short])
        if (-not $nics -and $w.DhcpServer) {
            if ($null -eq $leases) {
                try { $leases = @(Get-DUDhcpLease -DhcpServer $w.DhcpServer) }
                catch { $leases = @(); Write-DULog "DHCP-Abfrage bei $($w.DhcpServer) fehlgeschlagen: $($_.Exception.Message)" 'WARN' }
            }
            $nics = @($leases | Where-Object { ($_.HostName -split '\.')[0] -eq $short } | ForEach-Object { [pscustomobject]@{ Mac = $_.ClientId; IP = [string]$_.IPAddress; Prefix = $(if ($_.Prefix) { [int]$_.Prefix } else { 24 }) } })
        }
        if (-not $nics) { Write-DULog "$c : WakeOnLan | keine MAC-Adresse bekannt (einmal online scannen oder WakeOnLan.DhcpServer setzen)" 'WARN'; continue }
        foreach ($n in $nics) { if ($n.Mac) { $jobs.Add([pscustomobject]@{ Name = $c; Mac = $n.Mac; IP = $n.IP; Prefix = $n.Prefix }) } }
    }
    $udp = New-Object System.Net.Sockets.UdpClient
    $udp.EnableBroadcast = $true
    try {
        foreach ($j in $jobs) {
            $hex = ($j.Mac -replace '[^0-9A-Fa-f]')
            if ($hex.Length -ne 12) { Write-DULog "$($j.Name) : WakeOnLan | ungültige MAC $($j.Mac)" 'WARN'; continue }
            $mac = [byte[]]($hex -split '(..)' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) })
            $pkt = [byte[]](@(0xFF) * 6 + ($mac * 16))
            $dest = @('255.255.255.255')
            if ($j.IP -and $j.Prefix -gt 0 -and $j.Prefix -lt 31) {
                # gerichteter Broadcast ins Subnetz des Clients (Router muss ihn durchlassen)
                $ipb = ([Net.IPAddress]$j.IP).GetAddressBytes(); [array]::Reverse($ipb)
                $ipi = [BitConverter]::ToUInt32($ipb, 0); $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $j.Prefix))
                $bc = [BitConverter]::GetBytes([uint32](($ipi -band $mask) -bor (-bnot $mask -band [uint32]::MaxValue))); [array]::Reverse($bc)
                $dest += ([Net.IPAddress]$bc).ToString()
            }
            foreach ($d in @($dest) + @($w.ExtraBroadcast | Where-Object { $_ })) {
                foreach ($port in 9, 7) { [void]$udp.Send($pkt, $pkt.Length, $d, $port) }
            }
            Write-DULog "$($j.Name) : WakeOnLan | Magic Packet an $($j.Mac) gesendet ($(@($dest) -join ', '))"
        }
    }
    finally { $udp.Close() }
}

# =============================================================================
# Benachrichtigung (Teams / Mail)
# =============================================================================
function Send-DUNotification {
    <#
    .SYNOPSIS  Schickt eine Zusammenfassung eines Laufs an Teams (Workflows-/Webhook-URL) und/oder per Mail.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$Summary, [string]$Title = 'WinDomain Toolkit', [object[]]$Details = @(), [string]$ReportPath, [hashtable]$Config, [switch]$Test)
    $cfg = if ($Config) { $Config } else { Import-DUConfig }
    $n = $cfg.Notify
    if (-not $Test -and -not $n.Enabled) { return }
    $cnt = { param($s) @($Summary | Where-Object Status -eq $s).Count }
    $problems = @($Summary | Where-Object { $_.Status -in 'Failed', 'Partial', 'Unreachable', 'Busy' })
    if (-not $Test -and $n.OnlyOnProblems -and -not $problems) { Write-DULog 'Benachrichtigung entfällt (keine Probleme).'; return }
    $p1 = @($Details | Where-Object { $_.Priority -eq 'P1 Sofort' -and $_.Action -in 'Available', 'Missing' })
    $facts = [ordered]@{
        'Computer'       = $Summary.Count
        'Erfolgreich'    = & $cnt 'Success'
        'Teilweise'      = & $cnt 'Partial'
        'Fehler'         = & $cnt 'Failed'
        'Offline'        = & $cnt 'Unreachable'
        'Beschäftigt'    = & $cnt 'Busy'
        'Neustart nötig' = @($Summary | Where-Object RebootRequired).Count
    }
    if ($p1) { $facts['Offen mit P1 (KEV)'] = "$($p1.Count) auf $(@($p1 | ForEach-Object ComputerName | Sort-Object -Unique).Count) Computern" }
    $probText = @($problems | Select-Object -First 15 | ForEach-Object { "$(($_.ComputerName -split '\.')[0]): $($_.Status) $(if ($_.Error) { "- $($_.Error)" })" })
    if ($Test) { $Title = "$Title (Test)" }

    if ($n.TeamsWebhook) {
        $body = @(
            @{ type = 'TextBlock'; text = $Title; weight = 'Bolder'; size = 'Medium'; wrap = $true }
            @{ type = 'FactSet'; facts = @($facts.GetEnumerator() | ForEach-Object { @{ title = $_.Key; value = [string]$_.Value } }) }
        )
        if ($probText) { $body += @{ type = 'TextBlock'; text = ($probText -join "`n`n"); wrap = $true; spacing = 'Medium'; color = 'Attention' } }
        if ($ReportPath) { $body += @{ type = 'TextBlock'; text = "Report: $ReportPath"; wrap = $true; isSubtle = $true } }
        $card = @{ type = 'message'; attachments = @(@{ contentType = 'application/vnd.microsoft.card.adaptive'
                   content = @{ '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'; type = 'AdaptiveCard'; version = '1.4'; body = $body } }) }
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            $json = $card | ConvertTo-Json -Depth 12
            $ip = @{ Uri = $n.TeamsWebhook; Method = 'Post'; ContentType = 'application/json; charset=utf-8'; Body = [Text.Encoding]::UTF8.GetBytes($json); UseBasicParsing = $true; ErrorAction = 'Stop' }
            if ($cfg.Vulnerability.Proxy) { $ip.Proxy = $cfg.Vulnerability.Proxy; $ip.ProxyUseDefaultCredentials = $true }
            Invoke-RestMethod @ip | Out-Null
            Write-DULog 'Benachrichtigung an Teams gesendet.' 'OK'
        }
        catch { Write-DULog "Teams-Benachrichtigung fehlgeschlagen: $($_.Exception.Message)" 'WARN' }
    }
    $r = $cfg.Reporting
    if ($n.Mail -and $r.SmtpServer -and $r.MailTo) {
        $html = "<h3>$(ConvertTo-DUHtmlEncoded $Title)</h3><table>" + (($facts.GetEnumerator() | ForEach-Object { "<tr><td>$($_.Key)</td><td><b>$($_.Value)</b></td></tr>" }) -join '') + '</table>'
        if ($probText) { $html += '<p>' + (($probText | ForEach-Object { ConvertTo-DUHtmlEncoded $_ }) -join '<br>') + '</p>' }
        $mp = @{ SmtpServer = $r.SmtpServer; From = $r.MailFrom; To = $r.MailTo; Subject = $Title; Body = $html; BodyAsHtml = $true; Encoding = 'UTF8'; ErrorAction = 'Stop' }
        if ($r.SmtpPort) { $mp.Port = [int]$r.SmtpPort }
        if ($r.SmtpUseSsl) { $mp.UseSsl = $true }
        if ($ReportPath -and (Test-Path $ReportPath)) { $mp.Attachments = $ReportPath }
        try { Send-MailMessage @mp; Write-DULog "Benachrichtigung per Mail an $($r.MailTo -join ', ') gesendet." 'OK' }
        catch { Write-DULog "Mail-Benachrichtigung fehlgeschlagen: $($_.Exception.Message)" 'WARN' }
    }
}

# =============================================================================
# Update-Ringe mit Zeitplan und Wartungsfenster
# =============================================================================
function Get-DURing {
    <#
    .SYNOPSIS  Zeigt die konfigurierten Ringe mit Zeitplan, letztem Lauf und ob der geplante Task eingerichtet ist.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath, [string]$Name)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $stateDir = Join-Path (Get-DUVulnCacheDir $cfg) 'Rings'
    foreach ($r in @($cfg.Rings.List)) {
        if (-not $r -or ($Name -and $r.Name -ne $Name)) { continue }
        $sf = Join-Path $stateDir "$($r.Name).json"
        $st = if (Test-Path $sf) { Get-Content $sf -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
        $task = Get-ScheduledTask -TaskName "DomainUpdate-Ring-$($r.Name)" -ErrorAction SilentlyContinue
        $next = if ($task) { ($task | Get-ScheduledTaskInfo).NextRunTime } else { $null }
        [pscustomobject]@{
            Name = $r.Name; Enabled = ($r.Enabled -ne $false)
            Target = if ($r.Computers) { "$(@($r.Computers).Count) Computer" } else { "$($r.Type) in $($r.SearchBase)" }
            Schedule = "$((@($r.Days) -join ',')) $($r.Time)"; Window = $r.Window
            RebootMode = $r.RebootMode; RebootAt = $r.RebootAt; RequireRing = $r.RequireRing
            LastRun = if ($st) { $st.Time } else { '' }; LastResult = if ($st) { $st.Text } else { '' }
            Task = if ($task) { "eingerichtet ($($task.Principal.UserId))" } else { 'nicht eingerichtet' }
            NextRun = if ($next -and $next.Year -gt 2000) { $next.ToString('dd.MM.yyyy HH:mm') } else { '' }
        }
    }
}
function Test-DUWindow {
    param([string]$Window, [datetime]$Now = (Get-Date))
    if (-not $Window) { return $true }
    if ($Window -notmatch '^(\d{1,2}:\d{2})\s*-\s*(\d{1,2}:\d{2})$') { return $true }
    $a = [timespan]::Parse($Matches[1]); $b = [timespan]::Parse($Matches[2]); $t = $Now.TimeOfDay
    if ($a -le $b) { return ($t -ge $a -and $t -le $b) }
    ($t -ge $a -or $t -le $b)   # über Mitternacht, z. B. 22:00-05:00
}
function Invoke-DURing {
    <#
    .SYNOPSIS  Führt einen Update-Ring aus (Pilot, Breite, Server ...): Wartungsfenster prüfen, Vorgänger-Ring prüfen, ggf. wecken, installieren.
    .EXAMPLE   Invoke-DURing -Name Pilot
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [string]$ConfigPath, [switch]$ScanOnly, [switch]$Force, [switch]$PassThru)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $ring = @($cfg.Rings.List | Where-Object { $_.Name -eq $Name })[0]
    if (-not $ring) { throw "Ring '$Name' ist in der Konfiguration (Rings.List) nicht definiert." }
    $stateDir = Join-Path (Get-DUVulnCacheDir $cfg) 'Rings'; New-Item -ItemType Directory $stateDir -Force | Out-Null
    $save = { param($text) @{ Time = (Get-Date -Format 'yyyy-MM-dd HH:mm'); Text = $text } | ConvertTo-Json | Set-Content (Join-Path $stateDir "$Name.json") -Encoding UTF8 }
    if ($ring.Enabled -eq $false -and -not $Force) { Write-DULog "Ring $Name ist deaktiviert." 'WARN'; return }
    if (-not $Force -and -not (Test-DUWindow $ring.Window)) { Write-DULog "Ring $Name : außerhalb des Wartungsfensters $($ring.Window) - nichts getan." 'WARN'; & $save "übersprungen: außerhalb Wartungsfenster"; return }
    if ($ring.RequireRing -and -not $Force) {
        $pf = Join-Path $stateDir "$($ring.RequireRing).json"
        $prev = if (Test-Path $pf) { Get-Content $pf -Raw | ConvertFrom-Json } else { $null }
        $maxAge = if ($ring.RequireWithinDays) { [int]$ring.RequireWithinDays } else { 14 }
        $maxFail = if ($null -ne $ring.MaxFailedPercent) { [int]$ring.MaxFailedPercent } else { 20 }
        if (-not $prev -or -not $prev.Total -or ([datetime]$prev.Time) -lt (Get-Date).AddDays(-$maxAge)) {
            Write-DULog "Ring $Name : Vorgänger-Ring $($ring.RequireRing) lief nicht in den letzten $maxAge Tagen - Freigabe fehlt." 'WARN'; & $save "gesperrt: $($ring.RequireRing) fehlt"; return
        }
        if ($prev.FailedPercent -gt $maxFail) {
            Write-DULog "Ring $Name : Vorgänger-Ring $($ring.RequireRing) hatte $($prev.FailedPercent) % Fehler (> $maxFail %) - gestoppt." 'WARN'; & $save "gesperrt: $($ring.RequireRing) $($prev.FailedPercent) % Fehler"; return
        }
        if ($ring.DelayDays -and ((Get-Date).Date - ([datetime]$prev.Time).Date).TotalDays -lt [int]$ring.DelayDays) {
            Write-DULog "Ring $Name : wartet noch, $($ring.RequireRing) lief erst am $($prev.Time) (Abstand $($ring.DelayDays) Tage)." 'WARN'; & $save "wartet auf Abstand zu $($ring.RequireRing)"; return
        }
    }
    $p = @{ ConfigPath = $cfg._ConfigPath; ScanOnly = $ScanOnly; PassThru = $true; Confirm = $false }
    if ($ring.Computers) { $p.ComputerName = @($ring.Computers) }
    else {
        $type = if ($ring.Type) { $ring.Type } else { 'Workstations' }
        $p.ComputerName = @(Get-DUTargetComputer -SearchBase $ring.SearchBase -Type $type -MaxLastLogonDays $cfg.Targets.MaxLastLogonDays -ExcludeComputers $cfg.Targets.ExcludeComputers).DNSHostName
    }
    if (-not $p.ComputerName) { Write-DULog "Ring $Name : keine Computer gefunden." 'WARN'; & $save 'keine Computer'; return }
    if ($ring.RebootMode) { $p.RebootMode = $ring.RebootMode }
    if ($ring.RebootAt) { $p.RebootAt = $ring.RebootAt }
    if ($ring.RebootServers) { $p.RebootServers = $true }
    if ($ring.WakeOnLan) { $p.WakeOnLan = $true }
    Write-DULog "Ring $Name startet: $(@($p.ComputerName).Count) Computer$(if ($ring.Window) { ", Fenster $($ring.Window)" })."
    $res = @(Invoke-DomainUpdate @p -RunLabel "Ring $Name")
    $total = @($res | Where-Object { $_.Status -ne 'Unreachable' }).Count
    $failed = @($res | Where-Object Status -eq 'Failed').Count
    $pct = if ($total) { [math]::Round(100 * $failed / $total) } else { 0 }
    @{ Time = (Get-Date -Format 'yyyy-MM-dd HH:mm'); Total = $total; Failed = $failed; FailedPercent = $pct
       Text = "$total bearbeitet, $failed Fehler ($pct %), $(@($res | Where-Object Status -eq 'Unreachable').Count) offline" } |
        ConvertTo-Json | Set-Content (Join-Path $stateDir "$Name.json") -Encoding UTF8
    if ($PassThru) { $res }
}
function Register-DURingSchedule {
    <#
    .SYNOPSIS  Richtet für jeden aktiven Ring einen geplanten Task auf dem Update-Server ein.
               Konto: -Credential (Domänen-Admin/Update-Konto) oder -GmsaAccount 'CONTOSO\gmsa-update$'.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$ConfigPath, [pscredential]$Credential, [string]$GmsaAccount, [string]$Name)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if (-not $Credential -and -not $GmsaAccount) { throw 'Bitte -Credential (Konto mit Adminrechten auf den Clients) oder -GmsaAccount angeben.' }
    $root = Split-Path $script:ModuleRoot
    $starter = Join-Path $root 'Start-DomainUpdate.ps1'
    foreach ($r in @($cfg.Rings.List)) {
        if (-not $r -or $r.Enabled -eq $false -or ($Name -and $r.Name -ne $Name)) { continue }
        $days = @($r.Days | Where-Object { $_ }); if (-not $days) { $days = @('Wednesday') }
        $time = if ($r.Time) { $r.Time } else { '22:00' }
        $tn = "DomainUpdate-Ring-$($r.Name)"
        if (-not $PSCmdlet.ShouldProcess($tn, "Task anlegen ($($days -join ',') $time)")) { continue }
        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$starter`" -Ring `"$($r.Name)`" -ConfigPath `"$($cfg._ConfigPath)`""
        $trg = if ($r.WeeksInterval -gt 1) { New-ScheduledTaskTrigger -Weekly -DaysOfWeek $days -At $time -WeeksInterval $r.WeeksInterval } else { New-ScheduledTaskTrigger -Weekly -DaysOfWeek $days -At $time }
        $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 8) -MultipleInstances IgnoreNew
        if ($GmsaAccount) {
            $pri = New-ScheduledTaskPrincipal -UserId $GmsaAccount -LogonType Password -RunLevel Highest
            Register-ScheduledTask -TaskName $tn -TaskPath '\DomainUpdate\' -Action $act -Trigger $trg -Settings $set -Principal $pri -Force | Out-Null
        }
        else {
            Register-ScheduledTask -TaskName $tn -TaskPath '\DomainUpdate\' -Action $act -Trigger $trg -Settings $set -RunLevel Highest `
                -User $Credential.UserName -Password $Credential.GetNetworkCredential().Password -Force | Out-Null
        }
        Write-DULog "Ring $($r.Name): Task $tn eingerichtet ($($days -join ', ') $time, Konto $(if ($GmsaAccount) { $GmsaAccount } else { $Credential.UserName }))." 'OK'
    }
}
function Unregister-DURingSchedule {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Name)
    foreach ($t in @(Get-ScheduledTask -TaskPath '\DomainUpdate\' -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'DomainUpdate-Ring-*' -and (-not $Name -or $_.TaskName -eq "DomainUpdate-Ring-$Name") })) {
        if ($PSCmdlet.ShouldProcess($t.TaskName, 'Task entfernen')) { Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false; Write-DULog "Task $($t.TaskName) entfernt." 'OK' }
    }
}

# =============================================================================
# Sicherheit: gMSA, Skriptsignierung, WinRM über HTTPS
# =============================================================================
function Update-DUGpoExtension {
    # CSE in gPCMachineExtensionNames ergänzen und GPO-Version erhöhen (AD + GPT.INI)
    param([guid]$GpoId, [string[]]$Cse, [string]$Tool)
    $dom = Get-ADDomain
    $gpoDir = "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies\{$GpoId}"
    $dn = "CN={$GpoId},CN=Policies,CN=System,$($dom.DistinguishedName)"
    $ad = Get-ADObject -Identity $dn -Properties gPCMachineExtensionNames, versionNumber
    $map = @{}
    foreach ($m in [regex]::Matches([string]$ad.gPCMachineExtensionNames, '\[([^\]]+)\]')) {
        $g = @([regex]::Matches($m.Groups[1].Value, '\{[0-9A-Fa-f\-]+\}') | ForEach-Object { $_.Value.ToUpper() })
        if ($g.Count) { $map[$g[0]] = @($g | Select-Object -Skip 1) }
    }
    foreach ($c in $Cse) {
        if (-not $map.ContainsKey($c)) { $map[$c] = @() }
        if ($map[$c] -notcontains $Tool) { $map[$c] = @($map[$c]) + $Tool }
    }
    $ext = ($map.Keys | Sort-Object | ForEach-Object { '[' + $_ + ((@($map[$_]) | Sort-Object) -join '') + ']' }) -join ''
    $ver = [int]$ad.versionNumber
    $newVer = (($ver -shr 16) -shl 16) + (($ver -band 0xFFFF) + 1)
    Set-ADObject -Identity $dn -Replace @{ gPCMachineExtensionNames = $ext; versionNumber = $newVer }
    $ini = Join-Path $gpoDir 'GPT.INI'
    $iniText = if (Test-Path $ini) { Get-Content $ini -Raw } else { "[General]`r`n" }
    if ($iniText -match 'Version=\d+') { $iniText = $iniText -replace 'Version=\d+', "Version=$newVer" } else { $iniText = $iniText.TrimEnd() + "`r`nVersion=$newVer`r`n" }
    [IO.File]::WriteAllText($ini, $iniText, [Text.Encoding]::ASCII)
}

function New-DUServiceAccount {
    <#
    .SYNOPSIS  Richtet ein gMSA für die automatischen Läufe ein: Gruppe DU-UpdateAdmins, gMSA (Kennwort verwaltet das AD),
               Installation auf dem Update-Server und optional eine GPO, die die Gruppe auf den Clients zu lokalen Admins macht.
    .EXAMPLE   New-DUServiceAccount -Name gmsa-update -TargetOU 'OU=Computer,DC=contoso,DC=local'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$Name = 'gmsa-update',
        [string]$GroupName = 'DU-UpdateAdmins',
        [string]$UpdateServer = $env:COMPUTERNAME,
        [string[]]$TargetOU,
        [string]$GpoName = 'DomainUpdate - Update-Konto als lokaler Admin'
    )
    Import-Module ActiveDirectory -Verbose:$false -ErrorAction Stop
    $dom = Get-ADDomain
    if (-not (Get-KdsRootKey)) {
        if (-not $PSCmdlet.ShouldProcess($dom.DNSRoot, 'KDS-Stammschlüssel anlegen')) { return }
        # -10 h: sofort nutzbar (in Domänen mit einem DC unkritisch; bei mehreren DCs sonst 10 h Replikationswartezeit)
        Add-KdsRootKey -EffectiveTime ((Get-Date).AddHours(-10)) | Out-Null
        Write-DULog 'KDS-Stammschlüssel angelegt.' 'OK'
    }
    $grp = Get-ADGroup -Filter "Name -eq '$GroupName'" -ErrorAction SilentlyContinue
    if (-not $grp) { $grp = New-ADGroup -Name $GroupName -GroupScope Global -GroupCategory Security -Description 'DomainUpdate: lokale Admins auf Clients/Servern' -PassThru; Write-DULog "Gruppe $GroupName angelegt." 'OK' }
    $srv = Get-ADComputer $UpdateServer
    $sa = Get-ADServiceAccount -Filter "Name -eq '$Name'" -ErrorAction SilentlyContinue
    if (-not $sa) {
        $sa = New-ADServiceAccount -Name $Name -DNSHostName "$Name.$($dom.DNSRoot)" -PrincipalsAllowedToRetrieveManagedPassword $srv -Enabled $true -PassThru
        Write-DULog "gMSA $Name angelegt (Kennwort abrufbar für $UpdateServer)." 'OK'
    }
    Add-ADGroupMember -Identity $grp -Members $sa -ErrorAction SilentlyContinue
    try { Install-ADServiceAccount -Identity $Name -ErrorAction Stop; Write-DULog "gMSA auf $env:COMPUTERNAME installiert, Test: $(Test-ADServiceAccount $Name)" 'OK' }
    catch { Write-DULog "Install-ADServiceAccount: $($_.Exception.Message) (Update-Server neu starten, damit die neue Berechtigung greift, dann erneut ausführen)" 'WARN' }

    if ($TargetOU) {
        Import-Module GroupPolicy -Verbose:$false -ErrorAction Stop
        $gpo = Get-GPO -Name $GpoName -ErrorAction SilentlyContinue
        if (-not $gpo) { $gpo = New-GPO -Name $GpoName -Comment 'DomainUpdate: Gruppe DU-UpdateAdmins in lokale Administratoren' }
        $gpoDir = "\\$($dom.DNSRoot)\SYSVOL\$($dom.DNSRoot)\Policies\{$($gpo.Id)}\Machine\Preferences\Groups"
        New-Item -ItemType Directory -Path $gpoDir -Force | Out-Null
        $sid = $grp.SID.Value; $member = "$($dom.NetBIOSName)\$GroupName"
        $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2" changed="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" uid="{$(([guid]::NewGuid()).ToString().ToUpper())}"><Properties action="U" newName="" description="" deleteAllUsers="0" deleteAllGroups="0" removeAccounts="0" groupSid="S-1-5-32-544" groupName="Administrators (built-in)"><Members><Member name="$member" action="ADD" sid="$sid"/></Members></Properties></Group></Groups>
"@
        [IO.File]::WriteAllText((Join-Path $gpoDir 'Groups.xml'), $xml, (New-Object Text.UTF8Encoding($false)))
        Update-DUGpoExtension -GpoId $gpo.Id -Cse '{00000000-0000-0000-0000-000000000000}', '{17D89FEC-5C44-4972-B12D-241CAEF74509}' -Tool '{79F92669-4224-476C-9C5C-6EFB4D87DF4A}'
        foreach ($ou in $TargetOU) {
            if (-not ((Get-GPInheritance -Target $ou).GpoLinks | Where-Object GpoId -eq $gpo.Id)) { New-GPLink -Guid $gpo.Id -Target $ou -LinkEnabled Yes | Out-Null }
            Write-DULog "GPO '$GpoName' mit $ou verknüpft." 'OK'
        }
    }
    Write-DULog "Fertig. In der GUI (Automatik > Zeitpläne einrichten) als Konto '$($dom.NetBIOSName)\$Name`$' eintragen." 'OK'
}

function Set-DUScriptSignature {
    <#
    .SYNOPSIS  Signiert alle Skripte des Tools mit einem Codesignatur-Zertifikat (dann reicht Execution Policy "AllSigned").
    .EXAMPLE   Set-DUScriptSignature                       # erstes Codesignatur-Zertifikat des Benutzers/Computers
    .EXAMPLE   Set-DUScriptSignature -Thumbprint 'AB12…' -TimestampServer 'http://timestamp.digicert.com'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Thumbprint, [string]$TimestampServer, [string]$Path = (Split-Path $script:ModuleRoot))
    $certs = @(Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert -ErrorAction SilentlyContinue | Where-Object { $_.NotAfter -gt (Get-Date) })
    $cert = if ($Thumbprint) { $certs | Where-Object Thumbprint -eq $Thumbprint | Select-Object -First 1 } else { $certs | Sort-Object NotAfter -Descending | Select-Object -First 1 }
    if (-not $cert) { throw 'Kein gültiges Codesignatur-Zertifikat gefunden. Aus der eigenen CA (Vorlage "Codesignatur") anfordern oder zum Test: New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=DomainUpdate" -CertStoreLocation Cert:\CurrentUser\My' }
    $files = Get-ChildItem $Path -Recurse -Include *.ps1, *.psm1, *.psd1
    foreach ($f in $files) {
        if (-not $PSCmdlet.ShouldProcess($f.FullName, 'signieren')) { continue }
        $p = @{ FilePath = $f.FullName; Certificate = $cert; HashAlgorithm = 'SHA256' }
        if ($TimestampServer) { $p.TimestampServer = $TimestampServer }
        $s = Set-AuthenticodeSignature @p
        Write-DULog "$($f.Name): $($s.Status)" $(if ($s.Status -eq 'Valid') { 'OK' } else { 'WARN' })
    }
    Write-DULog "Signiert mit '$($cert.Subject)'. Das Zertifikat per GPO an 'Vertrauenswürdige Herausgeber' (und bei eigener CA die Stammzertifizierungsstelle) verteilen, dann kann die Execution Policy auf AllSigned." 'OK'
}

$script:HttpsListenerBlock = {
    param([string]$AllowedIP)
    $fqdn = ([Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName
    $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $_.NotAfter -gt (Get-Date) -and $_.HasPrivateKey -and
        ($_.EnhancedKeyUsageList.ObjectId -contains '1.3.6.1.5.5.7.3.1') -and
        ($_.Subject -match [regex]::Escape($fqdn) -or ($_.DnsNameList.Unicode -contains $fqdn))
    } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) { return "kein passendes Serverzertifikat für $fqdn (Computer-Zertifikat per Autoenrollment aus der eigenen CA nötig)" }
    $have = Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains 'Transport=HTTPS' }
    if ($have) { Remove-Item -Path "WSMan:\localhost\Listener\$($have.Name)" -Recurse -Force }
    New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -HostName $fqdn -Force | Out-Null
    $rule = Get-NetFirewallRule -Name 'DomainUpdate-WinRM-HTTPS' -ErrorAction SilentlyContinue
    if ($rule) { Remove-NetFirewallRule -Name 'DomainUpdate-WinRM-HTTPS' }
    $fw = @{ Name = 'DomainUpdate-WinRM-HTTPS'; DisplayName = 'DomainUpdate WinRM HTTPS (5986)'; Direction = 'Inbound'; Protocol = 'TCP'; LocalPort = 5986; Action = 'Allow'; Profile = 'Domain,Private' }
    if ($AllowedIP) { $fw.RemoteAddress = $AllowedIP -split '[,; ]+' }
    New-NetFirewallRule @fw | Out-Null
    "HTTPS-Listener aktiv (Zertifikat $($cert.Thumbprint.Substring(0, 8)), läuft bis $($cert.NotAfter.ToString('dd.MM.yyyy')))"
}
function Enable-DUWinRMHttps {
    <#
    .SYNOPSIS  Richtet auf den Zielen einen WinRM-HTTPS-Listener (5986) mit dem Computer-Zertifikat ein (Verbindung noch über HTTP).
               Danach in der Konfiguration Execution.UseSSL = $true und WinRMPort = 5986 setzen.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName, [string]$AllowedIP, [pscredential]$Credential)
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:HttpsListenerBlock -ArgumentList $AllowedIP -Credential $Credential -Port 5985) {
        $txt = if ($r.Ok) { $r.Data } else { "FEHLER: $($r.Error)" }
        Write-DULog "$($r.ComputerName) : Wartung | WinRM HTTPS: $txt" $(if ($r.Ok -and $txt -like 'HTTPS*') { 'OK' } else { 'WARN' })
        [pscustomobject]@{ ComputerName = $r.ComputerName; Ok = ($r.Ok -and $txt -like 'HTTPS*'); Message = $txt }
    }
}

# =============================================================================
# Compliance: Patchstand über die Zeit, Ampel "X Tage ohne Update"
# =============================================================================
function Get-DUHistoryFile {
    param([hashtable]$Config)
    $d = Join-Path (Split-Path $Config.Reporting.OutputPath) 'History'
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    Join-Path $d 'compliance.csv'
}
function Add-DUComplianceSnapshot {
    # Hängt je Computer eine Zeile an die Verlaufsdatei an (nach jedem Lauf und beim Import von Freigabe-Ergebnissen)
    param([object[]]$Summary, [object[]]$Details, [hashtable]$Config, [bool]$ScanOnly)
    if ($Config.Compliance.Enabled -eq $false -or -not $Summary) { return }
    $f = Get-DUHistoryFile $Config
    $now = Get-Date -Format 'yyyy-MM-dd HH:mm'
    $rows = foreach ($s in $Summary) {
        $short = ($s.ComputerName -split '\.')[0].ToUpper()
        $d = @($Details | Where-Object { (($_.ComputerName -split '\.')[0]).ToUpper() -eq $short })
        $pending = @($d | Where-Object { $_.Action -in 'Available', 'Missing' -or ($_.Action -in 'Install', 'Upgrade' -and [string]$_.Result -notmatch '^Succeeded') })
        $installed = @($d | Where-Object { $_.Action -in 'Install', 'Upgrade' -and [string]$_.Result -match '^Succeeded' })
        [pscustomobject]@{
            Date = $now; Computer = $short; Status = $s.Status; Mode = if ($ScanOnly) { 'Scan' } else { 'Install' }
            Pending = $pending.Count; PendingP1 = @($pending | Where-Object Priority -eq 'P1 Sofort').Count; Installed = $installed.Count
            RebootRequired = [bool]$s.RebootRequired; OSBuild = $s.OSBuild
            # Scheiterte die Suche (Windows Update oder winget), ist 'nichts offen' keine Aussage
            UpToDate = ($s.Status -in 'Success', 'Partial' -and $pending.Count -eq 0 -and -not $s.Error)
        }
    }
    $rows | Export-Csv -Path $f -Append -NoTypeInformation -Delimiter ';' -Encoding UTF8
}
function Get-DUCompliance {
    <#
    .SYNOPSIS  Patchstand je Computer mit Ampel: grün = zuletzt aktuell innerhalb GreenDays, gelb bis YellowDays, rot darüber oder wenn kritische Updates (P1) seit mehr als 3 Tagen offen sind.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $green = if ($cfg.Compliance.GreenDays) { [int]$cfg.Compliance.GreenDays } else { 14 }
    $yellow = if ($cfg.Compliance.YellowDays) { [int]$cfg.Compliance.YellowDays } else { 30 }
    $f = Get-DUHistoryFile $cfg
    if (-not (Test-Path $f)) { return }
    $all = @(Import-Csv $f -Delimiter ';')
    foreach ($g in $all | Group-Object Computer) {
        $rows = @($g.Group | Sort-Object Date)
        $last = $rows[-1]
        $seen = @($rows | Where-Object { $_.Status -notin 'Unreachable', 'Busy' })
        $lastSeen = if ($seen) { $seen[-1] } else { $null }
        $ok = @($rows | Where-Object UpToDate -eq 'True')
        $lastOk = if ($ok) { [datetime]$ok[-1].Date } else { $null }
        # nie aktuell gewesen: ab dem ersten Auftauchen zählen
        $base = if ($lastOk) { $lastOk } elseif ($seen) { [datetime]$seen[0].Date } else { $null }
        $days = if ($base) { [int][math]::Floor(((Get-Date) - $base).TotalDays) } else { $null }
        $p1 = if ($lastSeen) { [int]$lastSeen.PendingP1 } else { 0 }
        # Seit wann sind ohne Unterbrechung P1-Updates offen? Läufe ohne Ergebnis (nicht erreichbar, beschäftigt) unterbrechen nicht
        $p1Since = $null
        if ($p1 -gt 0) { for ($i = $seen.Count - 1; $i -ge 0 -and [int]$seen[$i].PendingP1 -gt 0; $i--) { $p1Since = $seen[$i].Date } }
        $light = if ($null -eq $days -or $days -gt $yellow -or ($p1 -gt 0 -and -not (Get-DUP1RedDate $p1Since))) { 'Rot' } elseif ($days -gt $green -or $p1 -gt 0) { 'Gelb' } else { 'Grün' }
        [pscustomobject]@{
            Computer = $g.Name; Ampel = $light
            DaysSinceUpToDate = if ($null -ne $days) { $days } else { '' }
            LastUpToDate = if ($lastOk) { $lastOk.ToString('yyyy-MM-dd') } else { 'nie' }
            LastSeen = if ($lastSeen) { $lastSeen.Date } else { '' }; LastStatus = $last.Status
            Pending = if ($lastSeen) { [int]$lastSeen.Pending } else { '' }; PendingP1 = $p1; P1Since = [string]$p1Since
            RebootRequired = if ($lastSeen) { $lastSeen.RebootRequired } else { '' }; OSBuild = if ($lastSeen) { $lastSeen.OSBuild } else { '' }
        }
    }
}
function Export-DUComplianceReport {
    <#
    .SYNOPSIS  Schreibt das Compliance-Dashboard (HTML): Ampel je Computer und Verlauf je Woche.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath, [string]$OutputPath)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $f = Get-DUHistoryFile $cfg
    if (-not $OutputPath) { $OutputPath = Join-Path (Split-Path $f) 'Compliance.html' }
    $rows = @(Get-DUCompliance -Config $cfg | Sort-Object @{ e = { @{ 'Rot' = 0; 'Gelb' = 1; 'Grün' = 2 }[$_.Ampel] } }, Computer)
    $e = ${function:ConvertTo-DUHtmlEncoded}
    $cnt = { param($a) @($rows | Where-Object Ampel -eq $a).Count }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(@"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>WinDomain Toolkit Compliance</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222} h1{font-size:20px} h2{font-size:16px;margin-top:28px}
.cards{display:flex;gap:12px;margin:12px 0} .card{padding:10px 16px;border-radius:6px;min-width:110px;background:#f3f3f3} .card b{display:block;font-size:22px}
.g{background:#dff0d8} .y{background:#fcf8e3} .r{background:#f2dede}
table{border-collapse:collapse;font-size:12px} th,td{border:1px solid #ddd;padding:4px 8px;text-align:left} th{background:#2b579a;color:#fff}
</style></head><body>
<h1>WinDomain Toolkit – Compliance</h1>
<p>Stand $(Get-Date -Format 'dd.MM.yyyy HH:mm'). Grün = in den letzten $(if ($cfg.Compliance.GreenDays) { $cfg.Compliance.GreenDays } else { 14 }) Tagen vollständig aktuell, Gelb = bis $(if ($cfg.Compliance.YellowDays) { $cfg.Compliance.YellowDays } else { 30 }) Tage oder offenes P1-Update, Rot = länger, nie aktuell oder P1 seit über 7 Tagen offen.</p>
<div class="cards"><div class="card">Computer<b>$($rows.Count)</b></div><div class="card g">Grün<b>$(& $cnt 'Grün')</b></div><div class="card y">Gelb<b>$(& $cnt 'Gelb')</b></div><div class="card r">Rot<b>$(& $cnt 'Rot')</b></div></div>
<h2>Je Computer</h2><table><tr><th>Computer</th><th>Ampel</th><th>Tage seit aktuell</th><th>zuletzt aktuell</th><th>zuletzt gesehen</th><th>letzter Status</th><th>offen</th><th>davon P1</th><th>Neustart offen</th><th>Build</th></tr>
"@)
    foreach ($r in $rows) {
        $cls = @{ 'Rot' = 'r'; 'Gelb' = 'y'; 'Grün' = 'g' }[$r.Ampel]
        [void]$sb.AppendFormat('<tr><td>{0}</td><td class="{1}">{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td><td>{9}</td><td>{10}</td></tr>',
            (& $e $r.Computer), $cls, $r.Ampel, $r.DaysSinceUpToDate, $r.LastUpToDate, $r.LastSeen, $r.LastStatus, $r.Pending, $r.PendingP1, $(if ($r.RebootRequired -eq 'True') { 'ja' } else { '' }), (& $e $r.OSBuild))
    }
    [void]$sb.Append('</table>')
    # Verlauf je Woche: Anteil der Computer, die in der Woche (letzter Stand) aktuell waren
    if (Test-Path $f) {
        $all = @(Import-Csv $f -Delimiter ';' | Where-Object { $_.Status -notin 'Unreachable', 'Busy' })
        $cal = [Globalization.CultureInfo]::GetCultureInfo('de-DE').Calendar
        $weeks = $all | Group-Object { $d = [datetime]$_.Date; '{0}-KW{1:00}' -f $d.Year, $cal.GetWeekOfYear($d, 'FirstFourDayWeek', 'Monday') } | Sort-Object Name | Select-Object -Last 12
        if ($weeks) {
            [void]$sb.Append('<h2>Verlauf je Kalenderwoche</h2><table><tr><th>Woche</th><th>Computer gesehen</th><th>aktuell</th><th>Anteil aktuell</th><th>offene Updates gesamt</th><th>offene P1</th></tr>')
            foreach ($w in $weeks) {
                $lastPer = @($w.Group | Group-Object Computer | ForEach-Object { @($_.Group | Sort-Object Date)[-1] })
                $up = @($lastPer | Where-Object UpToDate -eq 'True').Count
                $pct = if ($lastPer.Count) { [math]::Round(100 * $up / $lastPer.Count) } else { 0 }
                [void]$sb.AppendFormat('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3} %</td><td>{4}</td><td>{5}</td></tr>', $w.Name, $lastPer.Count, $up, $pct,
                    (($lastPer | Measure-Object -Property Pending -Sum).Sum), (($lastPer | Measure-Object -Property PendingP1 -Sum).Sum))
            }
            [void]$sb.Append('</table>')
        }
    }
    [void]$sb.Append('</body></html>')
    [IO.File]::WriteAllText($OutputPath, $sb.ToString(), (New-Object Text.UTF8Encoding($true)))
    Write-DULog "Compliance-Dashboard: $OutputPath (Grün $(& $cnt 'Grün'), Gelb $(& $cnt 'Gelb'), Rot $(& $cnt 'Rot'))" 'OK'
    Get-Item $OutputPath
}

# =============================================================================
# Zentraler Download-Cache auf dem Update-Server
# =============================================================================
function Get-DUCachePath {
    param([hashtable]$Config)
    if ($Config.Cache.Path) { return $Config.Cache.Path }
    if ($Config.Cache.Share) { return $Config.Cache.Share }
    throw 'Cache.Path bzw. Cache.Share ist in der Konfiguration nicht gesetzt.'
}
function Get-DUAccountName {
    <# Sprachunabhängig: lokalisierten Kontonamen zu einer SID liefern (de-DE: S-1-5-32-544 = VORDEFINIERT\Administratoren) #>
    param([Parameter(Mandatory)][string]$Sid)
    try { (New-Object Security.Principal.SecurityIdentifier($Sid)).Translate([Security.Principal.NTAccount]).Value } catch { $Sid }
}
function Write-DULanguageInfo {
    # Systemsprache einmal je Sitzung ins Log, mit den daraus folgenden Kontonamen (Rechte werden immer per SID gesetzt)
    if ($script:DULangLogged) { return }
    $script:DULangLogged = $true
    $ui = try { [Globalization.CultureInfo]::InstalledUICulture.Name } catch { '?' }
    $loc = try { (Get-WinSystemLocale -ErrorAction Stop).Name } catch { '?' }
    Write-DULog ("Systemsprache {0} (Gebietsschema {1}): Konten werden per SID gesetzt, hier heißen sie {2}, {3}, {4}, {5}." -f $ui, $loc,
        (Get-DUAccountName 'S-1-5-32-544'), (Get-DUAccountName 'S-1-5-18'), (Get-DUAccountName 'S-1-5-11'), (Get-DUAccountName 'S-1-1-0'))
}

function Initialize-DUCache {
    <#
    .SYNOPSIS  Legt auf dem Update-Server den Cache-Ordner und die Freigabe an (Lesen: Domänencomputer, Vollzugriff: Administratoren).
    .EXAMPLE   Initialize-DUCache -Path D:\DomainUpdateCache -ShareName 'DomainUpdateCache$'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path = 'C:\DomainUpdate\Cache\Content', [string]$ShareName = 'DomainUpdateCache$', [string]$ConfigPath)
    if (-not $PSCmdlet.ShouldProcess($Path, "Ordner + Freigabe $ShareName anlegen")) { return }
    New-Item -ItemType Directory -Path (Join-Path $Path 'WU'), (Join-Path $Path 'Winget') -Force | Out-Null
    if (-not $ShareName) { $ShareName = 'DomainUpdateCache$' }
    Write-DULanguageInfo
    $dom = (Get-CimInstance Win32_ComputerSystem).Domain
    # Konten per SID (sprachunabhängig: auf deutschem Windows heißen sie VORDEFINIERT\Administratoren, Domänencomputer, Jeder ...)
    $sid = { param($s) New-Object Security.Principal.SecurityIdentifier($s) }
    $domSid = $null
    try { $domSid = (Get-ADDomain -ErrorAction Stop).DomainSID.Value } catch {
        try { $domSid = (New-Object Security.Principal.NTAccount("$env:USERDOMAIN\$env:COMPUTERNAME`$")).Translate([Security.Principal.SecurityIdentifier]).AccountDomainSid.Value } catch { } }
    # NTFS: Domänencomputer (Clients als SYSTEM) und angemeldete Benutzer lesen, Administratoren/SYSTEM voll
    $acl = Get-Acl $Path
    $acl.SetAccessRuleProtection($true, $false)
    $rules = @(
        @{ Id = (& $sid 'S-1-5-32-544'); R = 'FullControl'; N = 'Administratoren' },
        @{ Id = (& $sid 'S-1-5-18');     R = 'FullControl'; N = 'SYSTEM' },
        @{ Id = (& $sid 'S-1-5-11');     R = 'ReadAndExecute'; N = 'Authentifizierte Benutzer' })
    if ($domSid) { $rules += @{ Id = (& $sid "$domSid-515"); R = 'ReadAndExecute'; N = 'Domänencomputer' } }
    else { Write-DULog 'Domänen-SID nicht ermittelt: Domänencomputer erhalten Lesezugriff über "Authentifizierte Benutzer".' 'WARN' }
    foreach ($r in $rules) {
        try { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($r.Id, $r.R, 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
        catch { Write-DULog "Berechtigung $($r.N): $($_.Exception.Message)" 'WARN' }
    }
    Set-Acl -Path $Path -AclObject $acl
    if (-not (Get-SmbShare -Name $ShareName -ErrorAction SilentlyContinue)) {
        $everyone = Get-DUAccountName 'S-1-1-0'
        $admins   = Get-DUAccountName 'S-1-5-32-544'
        New-SmbShare -Name $ShareName -Path $Path -ReadAccess $everyone -FullAccess $admins -CachingMode None -ErrorAction Stop | Out-Null
    }
    $unc = "\\$($env:COMPUTERNAME).$dom\$ShareName"
    Write-DULog "Server-Cache eingerichtet: $Path, Freigabe $unc (Clients lesen, nur Admins schreiben)." 'OK'
    Write-DULog "In der Konfiguration eintragen: Cache.Enabled = `$true, Cache.Path = '$Path', Cache.Share = '$unc'" 'OK'
    [pscustomobject]@{ Path = $Path; Share = $unc }
}
function Test-DUCacheableWuUrl {
    # $true für klassische WU-Dateien (Endung .cab/.msu/.psf/.exe/.esd/.wim/.msi), $false für UUP-Teile
    # (filestreamingservice / Dateiname ohne Endung), deren Links an den anfragenden Client gebunden sind
    param([string]$Url)
    try { $uri = [uri]$Url } catch { return $false }
    if ($uri.AbsolutePath -match '(?i)/filestreamingservice/') { return $false }
    [IO.Path]::GetExtension($uri.AbsolutePath) -match '(?i)^\.(cab|msu|psf|exe|esd|wim|msi|msix|appx|appxbundle|msixbundle)$'
}
function Sync-DUCache {
    <#
    .SYNOPSIS  Lädt alles, was die Clients laut Scan brauchen, einmal auf den Server: Windows-Update-Dateien (Microsoft-Download-URLs
               aus dem Scan der Clients) und winget-Installer (winget download, mit Prüfsumme). Bereits vorhandene Dateien werden übersprungen.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Details, [hashtable]$Config, [string]$ConfigPath)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $root = Get-DUCachePath $cfg
    if (-not (Test-Path -LiteralPath $root) -or ($cfg.Cache.Share -and -not (Test-Path -LiteralPath $cfg.Cache.Share))) {
        # Beim ersten Mal Ordner + Freigabe automatisch anlegen
        # Split-Path -Leaf liefert bei \\SERVER\Freigabe einen Leerstring (Freigabe gilt als Stamm) -> selbst zerlegen
        $shareName = if ($cfg.Cache.Share) { @(([string]$cfg.Cache.Share).TrimEnd('\') -split '\\' | Where-Object { $_ })[-1] } else { 'DomainUpdateCache$' }
        try { Initialize-DUCache -Path $root -ShareName $shareName -Confirm:$false | Out-Null }
        catch { Write-DULog "Server-Cache konnte nicht eingerichtet werden: $($_.Exception.Message) - Clients laden dann selbst aus dem Internet." 'WARN'; return }
    }
    New-Item -ItemType Directory -Path (Join-Path $root 'WU'), (Join-Path $root 'Winget') -Force | Out-Null
    $need = @($Details | Where-Object { $_ -and $_.Action -in 'Available', 'Missing', 'Pending', 'Install', 'Upgrade' })

    # --- Windows Update: Dateien direkt von Microsoft (gleiche URLs, die der Client selbst nutzen würde) ---
    if ($cfg.Cache.WindowsUpdate -ne $false) {
        $all = @($need | Where-Object Type -eq 'WindowsUpdate' | ForEach-Object { ([string]$_.Files) -split '\s+' } | Where-Object { $_ -match '^https?://' } | Sort-Object -Unique)
        # Nur klassische Update-Dateien (.cab/.msu/.psf/.exe …) lassen sich zentral laden. UUP-Pakete neuer
        # Windows-11-Updates (filestreamingservice, Dateiname = GUID ohne Endung, oft Tausende Teile) haben zeitlich
        # signierte Links nur für den anfragenden Client - der Server bekommt 403. Diese lädt jeder Client selbst.
        $urls = @($all | Where-Object { Test-DUCacheableWuUrl $_ })
        # gleiche Datei unter mehreren Links (andere Parameter/Spiegel) nur einmal laden
        $urls = @($urls | Group-Object { [IO.Path]::GetFileName(([uri]$_).AbsolutePath).ToLowerInvariant() } | ForEach-Object { $_.Group[0] })
        $uup = $all.Count - $urls.Count
        if ($uup) { Write-DULog "Server-Cache: $uup Windows-Update-Teile sind UUP-Pakete mit client-gebundenen Links (z. B. kumulative Updates/Funktionsupdates für Windows 11) - die lädt jeder Client selbst (Übermittlungsoptimierung)." }
        $todo = @($urls | Where-Object { -not (Test-Path -LiteralPath (Join-Path $root ('WU\' + [IO.Path]::GetFileName(([uri]$_).AbsolutePath)))) })
        Write-DULog "Server-Cache: Windows Update $($urls.Count) Dateien benötigt, $($todo.Count) neu zu laden."
        $i = 0; $denied = 0
        foreach ($u in $todo) {
            $i++
            if ($denied -ge 5) {
                Write-DULog "Server-Cache: Microsoft verweigert den Download $denied-mal hintereinander (403) - Abbruch, die restlichen $($todo.Count - $i + 1) Dateien laden die Clients selbst." 'WARN'
                break
            }
            $name = [IO.Path]::GetFileName(([uri]$u).AbsolutePath)
            $dst = Join-Path $root "WU\$name"; $tmp = "$dst.part"
            Write-DULog "Server-Cache: lade WU $i/$($todo.Count) $name"
            try {
                try { Invoke-DUBitsDownload -Source $u -Destination $tmp -Label "WU $i/$($todo.Count) $name" }
                catch { Write-DULog "Server-Cache: BITS nicht möglich ($($_.Exception.Message)), lade direkt …"; Invoke-WebRequest -Uri $u -OutFile $tmp -UseBasicParsing -ErrorAction Stop }
                Move-Item -LiteralPath $tmp -Destination $dst -Force
            }
            catch {
                Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
                if ($_.Exception.Message -match '403|Unzulässig|Forbidden|Zugriffsrechte') { $denied++ } else { $denied = 0 }
                Write-DULog "Server-Cache: $name nicht geladen ($($_.Exception.Message)) - Clients laden selbst." 'WARN'
                continue
            }
            $denied = 0
        }
    }
    # --- winget: Installer einmal laden (winget download prüft die SHA256-Prüfsumme) ---
    if ($cfg.Cache.Winget -ne $false) {
        $winget = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source
        # 'latest' (Neuinstallation) -> aktuelle Version per winget show ermitteln
        $pk = @($need | Where-Object { $_.Type -eq 'Winget' -and $_.Id -and $_.Available } | ForEach-Object {
            if ($_.Available -ne 'latest') { $_ }
            elseif ($winget) {
                $sh = & $winget show --id $_.Id --exact --source winget --accept-source-agreements --disable-interactivity 2>&1 | Out-String
                $v = if ($sh -match '(?m)^\s*Version:\s*(\S+)') { $Matches[1] }
                if ($v) { [pscustomobject]@{ Id = $_.Id; Available = $v } } else { Write-DULog "Server-Cache: Version von $($_.Id) nicht ermittelbar - Clients laden selbst." 'WARN' }
            }
        } | Sort-Object Id, Available -Unique)
        if ($pk -and -not $winget) { Write-DULog 'Server-Cache: winget auf dem Server nicht gefunden - winget-Pakete laden die Clients selbst.' 'WARN' }
        elseif ($pk) {
            $arch = if ($cfg.Cache.WingetArchitecture) { $cfg.Cache.WingetArchitecture } else { 'x64' }
            foreach ($p in $pk) {
                $dir = Join-Path $root "Winget\$($p.Id)\$($p.Available)"
                if (Get-ChildItem -LiteralPath $dir -Filter *.yaml -ErrorAction SilentlyContinue) { continue }
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
                Write-DULog "Server-Cache: lade winget $($p.Id) $($p.Available)"
                $a = @('download', '--id', $p.Id, '--version', $p.Available, '--exact', '--source', 'winget', '--download-directory', $dir,
                       '--architecture', $arch, '--scope', 'machine', '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity')
                $o = & $winget @a 2>&1 | Out-String
                if ($LASTEXITCODE -ne 0) {
                    # zweiter Versuch ohne Scope (nicht jedes Paket kennt "machine")
                    $o = & $winget @($a | Where-Object { $_ -notin '--scope', 'machine' }) 2>&1 | Out-String
                }
                if ($LASTEXITCODE -ne 0 -or -not (Get-ChildItem -LiteralPath $dir -Filter *.yaml -ErrorAction SilentlyContinue)) {
                    Write-DULog "Server-Cache: winget $($p.Id) nicht geladen (Code $LASTEXITCODE) - Clients laden selbst." 'WARN'
                    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    # --- Aufräumen: Dateien, die länger nicht gebraucht wurden ---
    $days = if ($cfg.Cache.KeepDays) { [int]$cfg.Cache.KeepDays } else { 60 }
    $old = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$days) })
    if ($old) { $old | Remove-Item -Force -ErrorAction SilentlyContinue; Write-DULog "Server-Cache: $($old.Count) alte Dateien (> $days Tage) entfernt." }
    $st = Get-DUCacheStatus -Config $cfg
    Write-DULog "Server-Cache: $($st.Files) Dateien, $($st.SizeGB) GB." 'OK'
}
function Get-DUCacheStatus {
    [CmdletBinding()]
    param([hashtable]$Config, [string]$ConfigPath)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $root = Get-DUCachePath $cfg
    $f = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue | Where-Object Extension -ne '.part')
    [pscustomobject]@{
        Path = $root; Share = $cfg.Cache.Share; Enabled = [bool]$cfg.Cache.Enabled; Files = $f.Count
        SizeGB = [math]::Round((($f | Measure-Object Length -Sum).Sum) / 1GB, 2)
        WindowsUpdateFiles = @($f | Where-Object { $_.FullName -like "*\WU\*" -or $_.FullName -like '*/WU/*' }).Count
        WingetPackages = @(Get-ChildItem -LiteralPath (Join-Path $root 'Winget') -Directory -ErrorAction SilentlyContinue).Count
    }
}

# =============================================================================
# Systemdetails (Hardware, OS, Datenträger, USB, Software-Inventar)
# =============================================================================
$script:SystemInfoBlock = {
    param([string]$WorkDir, [bool]$NoSoftware, [int]$EventDays = 7)
    $ErrorActionPreference = 'SilentlyContinue'
    # Jeder Abschnitt einzeln abgesichert: fehlt ein Cmdlet/Feature (z. B. BitLocker auf Servern), bleiben die anderen Angaben erhalten
    $o = [ordered]@{}
    $warn = New-Object System.Collections.Generic.List[string]
    $has = { param($c) [bool](Get-Command $c -ErrorAction SilentlyContinue) }
    $sec = { param([string]$Name, [scriptblock]$Body) try { & $Body } catch { $warn.Add("${Name}: $($_.Exception.Message)") } }
    $g = { param($c, $f, $ns) $p = @{ ClassName = $c; ErrorAction = 'SilentlyContinue' }; if ($f) { $p.Filter = $f }; if ($ns) { $p.Namespace = $ns }; try { Get-CimInstance @p } catch { } }
    #<AV-ERKENNUNG>#
    $o.Collected    = (Get-Date).ToString('s')
    $o.ComputerName = $env:COMPUTERNAME
    $os = & $g Win32_OperatingSystem; $cs = & $g Win32_ComputerSystem; $bios = & $g Win32_BIOS
    & $sec 'System' {
        $csp = & $g Win32_ComputerSystemProduct; $bb = & $g Win32_BaseBoard
        $o.Domain = [string]$cs.Domain; $o.Manufacturer = [string]$cs.Manufacturer; $o.Model = [string]$cs.Model; $o.SystemFamily = [string]$cs.SystemFamily
        $o.SerialNumber = [string]$bios.SerialNumber; $o.Uuid = [string]$csp.UUID
        $o.BaseBoard = (@($bb.Manufacturer, $bb.Product) -join ' ').Trim()
    }
    & $sec 'BIOS' {
        $o.BiosVersion = [string]$bios.SMBIOSBIOSVersion; $o.BiosVendor = [string]$bios.Manufacturer
        $o.BiosDate = if ($bios.ReleaseDate) { ([datetime]$bios.ReleaseDate).ToString('yyyy-MM-dd') } else { '' }
        $o.BiosMode = if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State') { 'UEFI' } else { 'Legacy/unbekannt' }
        $o.SecureBoot = 'n/v'
        if (& $has 'Confirm-SecureBootUEFI') { try { $o.SecureBoot = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { } }
    }
    & $sec 'TPM' {
        $tpm = & $g Win32_Tpm $null 'root\cimv2\Security\MicrosoftTpm'
        $o.Tpm = if ($tpm) { "vorhanden, Version $(([string]$tpm.SpecVersion -split ',')[0]), aktiv: $($tpm.IsActivated_InitialValue)" } else { 'nicht gefunden' }
    }
    & $sec 'Betriebssystem' {
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $o.OS = [string]$os.Caption; $o.OSVersion = [string]$cv.DisplayVersion; $o.OSBuild = "$($cv.CurrentBuild).$($cv.UBR)"; $o.OSArch = [string]$os.OSArchitecture
        $o.OSInstallDate = if ($os.InstallDate) { ([datetime]$os.InstallDate).ToString('yyyy-MM-dd') } else { '' }
        $o.LastBoot = if ($os.LastBootUpTime) { ([datetime]$os.LastBootUpTime).ToString('s') } else { '' }
        $o.UptimeHours = if ($os.LastBootUpTime) { [math]::Round(((Get-Date) - [datetime]$os.LastBootUpTime).TotalHours, 1) } else { $null }
        $o.TimeZone = try { (Get-TimeZone).Id } catch { [TimeZoneInfo]::Local.Id }
    }
    & $sec 'Benutzer' {
        $o.LoggedOnUser = [string]$cs.UserName
        $o.Users = @(& $g Win32_Process "Name='explorer.exe'" | ForEach-Object { try { $u = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop; if ($u.User) { "$($u.Domain)\$($u.User)" } } catch { } } | Sort-Object -Unique)
    }
    & $sec 'CPU/RAM' {
        $o.Cpu = @(& $g Win32_Processor | ForEach-Object { [pscustomobject]@{ Name = ([string]$_.Name -replace '\s+', ' ').Trim(); Cores = $_.NumberOfCores; Threads = $_.NumberOfLogicalProcessors; MaxMHz = $_.MaxClockSpeed; LoadPct = $_.LoadPercentage } })
        $o.RamGB = [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 1)
        $o.RamFreeGB = [math]::Round(([double]$os.FreePhysicalMemory * 1KB) / 1GB, 1)
        $o.RamModules = @(& $g Win32_PhysicalMemory | ForEach-Object { [pscustomobject]@{ Slot = $_.DeviceLocator; GB = [math]::Round([double]$_.Capacity / 1GB, 0); MHz = $_.ConfiguredClockSpeed; Manufacturer = ([string]$_.Manufacturer).Trim(); PartNumber = ([string]$_.PartNumber).Trim() } })
        $o.RamSlots = (@(& $g Win32_PhysicalMemoryArray) | Measure-Object MemoryDevices -Sum).Sum
        $o.Gpu = @(& $g Win32_VideoController | ForEach-Object { "$($_.Name) (Treiber $($_.DriverVersion))" })
    }
    & $sec 'Festplatten' {
        $phys = if (& $has 'Get-PhysicalDisk') { @(Get-PhysicalDisk -ErrorAction SilentlyContinue) } else { @() }
        $o.Disks = @(if ($phys) {
            foreach ($d in $phys) {
                $rel = $null; if (& $has 'Get-StorageReliabilityCounter') { try { $rel = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch { } }
                [pscustomobject]@{ Number = $d.DeviceId; Model = $d.FriendlyName; Type = [string]$d.MediaType; Bus = [string]$d.BusType; SizeGB = [math]::Round([double]$d.Size / 1GB, 0)
                                   Health = [string]$d.HealthStatus; Serial = ([string]$d.SerialNumber).Trim(); Firmware = $d.FirmwareVersion
                                   WearPct = $rel.Wear; TempC = $rel.Temperature; PowerOnHours = $rel.PowerOnHours }
            }
        } else {
            & $g Win32_DiskDrive | ForEach-Object { [pscustomobject]@{ Number = $_.Index; Model = $_.Model; Type = ''; Bus = $_.InterfaceType; SizeGB = [math]::Round([double]$_.Size / 1GB, 0); Health = $_.Status; Serial = ([string]$_.SerialNumber).Trim(); Firmware = $_.FirmwareRevision } }
        })
    }
    & $sec 'Laufwerke' {
        $bl = @{}
        if (& $has 'Get-BitLockerVolume') { try { foreach ($v in @(Get-BitLockerVolume -ErrorAction Stop)) { $bl[$v.MountPoint] = "$($v.ProtectionStatus) ($($v.VolumeStatus), $([int]$v.EncryptionPercentage) %)" } } catch { } }
        else { foreach ($v in @(& $g Win32_EncryptableVolume $null 'root\cimv2\Security\MicrosoftVolumeEncryption')) { $bl[$v.DriveLetter] = switch ([int]$v.ProtectionStatus) { 1 { 'On' } 0 { 'Off' } default { '' } } } }
        $o.Volumes = @(& $g Win32_LogicalDisk 'DriveType=2 OR DriveType=3' | ForEach-Object {
            $pct = if ($_.Size) { [math]::Round(100 - ([double]$_.FreeSpace / [double]$_.Size * 100), 1) } else { $null }
            [pscustomobject]@{ Drive = $_.DeviceID; Label = $_.VolumeName; FileSystem = $_.FileSystem; SizeGB = [math]::Round([double]$_.Size / 1GB, 1); FreeGB = [math]::Round([double]$_.FreeSpace / 1GB, 1)
                               UsedPct = $pct; Removable = ($_.DriveType -eq 2); BitLocker = [string]$bl[$_.DeviceID] }
        })
    }
    & $sec 'USB' {
        $flt = '(?i)root hub|host controller|USB-Verbundgerät|composite device|generic usb hub|USB-Root-Hub|HID-konform|HID-compliant (vendor|system|consumer|device)'
        $dev = if (& $has 'Get-PnpDevice') {
            @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'USB\*' -or $_.InstanceId -like 'USBSTOR\*' -or $_.InstanceId -like 'HID\*' } |
              ForEach-Object { [pscustomobject]@{ Name = $_.FriendlyName; Class = $_.Class; Status = [string]$_.Status; Manufacturer = [string]$_.Manufacturer; InstanceId = $_.InstanceId } })
        } else {
            @(& $g Win32_PnPEntity "DeviceID LIKE 'USB%' OR DeviceID LIKE 'HID%'" | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Class = $_.PNPClass; Status = [string]$_.Status; Manufacturer = [string]$_.Manufacturer; InstanceId = $_.DeviceID } })
        }
        $o.Usb = @($dev | Where-Object { $_.Name -and $_.Name -notmatch $flt } | Sort-Object Class, Name -Unique)
    }
    & $sec 'Monitore' {
        $dec = { param($a) (($a | Where-Object { $_ -gt 0 } | ForEach-Object { [char]$_ }) -join '').Trim() }
        $o.Monitors = @(& $g WmiMonitorID $null 'root\wmi' | ForEach-Object { "$(& $dec $_.ManufacturerName) $(& $dec $_.UserFriendlyName) (SN $(& $dec $_.SerialNumberID))" })
    }
    & $sec 'Drucker' { $o.Printers = @(& $g Win32_Printer | Where-Object { $_.Name -notmatch '(?i)OneNote|PDF|XPS|Fax' } | ForEach-Object { $_.Name }) }
    & $sec 'Netzwerk' {
        $o.Network = @(& $g Win32_NetworkAdapterConfiguration 'IPEnabled=True' | ForEach-Object {
            $ip4 = @($_.IPAddress | Where-Object { $_ -match '^\d+\.' })
            $mask = @($_.IPSubnet | Where-Object { $_ -match '^\d+\.' })[0]
            $pre = 0; if ($mask) { try { $pre = ((([Net.IPAddress]$mask).GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2) }) -join '').Replace('0', '').Length } catch { } }
            [pscustomobject]@{ Name = $_.Description; Mac = $_.MACAddress; IP = ($ip4 -join ', '); Prefix = $pre; Gateway = (@($_.DefaultIPGateway) -join ', '); Dns = (@($_.DNSServerSearchOrder) -join ', '); Dhcp = $_.DHCPEnabled }
        })
        $o.Nics = @($o.Network | Where-Object { $_.Mac -and $_.IP } | ForEach-Object { [pscustomobject]@{ Mac = $_.Mac; IP = ($_.IP -split ',\s*')[0]; Prefix = $_.Prefix } })
    }
    & $sec 'Updates' {
        $hf = @(& $g Win32_QuickFixEngineering | Where-Object { $_.InstalledOn } | Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]::MinValue } } -Descending)
        $o.LastHotfix = if ($hf) { "$($hf[0].HotFixID) am $(try { ([datetime]$hf[0].InstalledOn).ToString('yyyy-MM-dd') } catch { $hf[0].InstalledOn })" } else { '' }
        $o.LastUpdate = ''
        try {
            $se = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
            $n = $se.GetTotalHistoryCount()
            if ($n) {
                $last = @($se.QueryHistory(0, [math]::Min($n, 50)) | Where-Object { $_.Title -and $_.ResultCode -in 2, 3 -and $_.Operation -eq 1 } | Sort-Object Date -Descending)[0]
                if ($last) { $o.LastUpdate = "$($last.Date.ToLocalTime().ToString('yyyy-MM-dd HH:mm')) - $($last.Title)" }
            }
        } catch { }
        $o.LastDomainUpdate = ''
        foreach ($f in 'result.json', 'result-scheduled.json') {
            $p = Join-Path $WorkDir $f
            if (Test-Path $p) { try { $d = Get-Content $p -Raw | ConvertFrom-Json; if ($d.EndTime -and (-not $o.LastDomainUpdate -or [datetime]$d.EndTime -gt [datetime]$o.LastDomainUpdate)) { $o.LastDomainUpdate = ([datetime]$d.EndTime).ToString('s') } } catch { } }
        }
        $pend = @()
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pend += 'CBS' }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pend += 'Windows Update' }
        if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations) { $pend += 'Dateiumbenennung' }
        $o.RebootPending = ($pend -join ', ')
    }
    & $sec 'Virenschutz' {
        $o.Defender = 'n/v'; $mp = $null
        if (& $has 'Get-MpComputerStatus') { try { $mp = Get-MpComputerStatus -ErrorAction Stop; $o.Defender = "Echtzeit: $($mp.RealTimeProtectionEnabled), Signaturen $(([datetime]$mp.AntivirusSignatureLastUpdated).ToString('yyyy-MM-dd')) ($($mp.AntivirusSignatureAge) Tage)" } catch { } }
        $o.Antivirus = @(& $avScan $mp)
        $o.Battery = @(& $g Win32_Battery | ForEach-Object { "$($_.Name) $($_.EstimatedChargeRemaining) %" })
    }
    & $sec 'Sicherheit' {
        $s = [ordered]@{}
        # BitLocker Systemlaufwerk (auch ohne BitLocker-Modul über WMI)
        $sd = $env:SystemDrive
        $bl = ''
        if (& $has 'Get-BitLockerVolume') { try { $v = Get-BitLockerVolume -MountPoint $sd -ErrorAction Stop; $bl = [string]$v.ProtectionStatus } catch { } }
        if (-not $bl) { $ev = & $g Win32_EncryptableVolume "DriveLetter='$sd'" 'root\cimv2\Security\MicrosoftVolumeEncryption'; if ($ev) { $bl = switch ([int]$ev.ProtectionStatus) { 1 { 'On' } 0 { 'Off' } default { 'Unknown' } } } else { $bl = 'nicht verfügbar' } }
        $s.BitLocker = $bl
        # Virenschutz
        $s.DefenderRealtime = $null; $s.SignatureAgeDays = $null; $s.AvProducts = (@($o.Antivirus) -join ', ')
        if (& $has 'Get-MpComputerStatus') { try { $mp = Get-MpComputerStatus -ErrorAction Stop; $s.DefenderRealtime = [bool]$mp.RealTimeProtectionEnabled; $s.SignatureAgeDays = [int]$mp.AntivirusSignatureAge; $s.DefenderService = [bool]$mp.AMServiceEnabled } catch { } }
        # Firewall je Profil
        $fw = @()
        if (& $has 'Get-NetFirewallProfile') { try { $fw = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { "$($_.Name)=$(if ($_.Enabled) { 'an' } else { 'AUS' })" }) } catch { } }
        if (-not $fw) { $cur = ''; foreach ($l in @(& netsh.exe advfirewall show allprofiles state 2>$null)) { if ($l -match '^(\S.*?)\s*(Profile|profil)\b' -or $l -match '^(Domain|Private|Public|Domäne|Privat|Öffentlich)') { $cur = ($l -split '\s')[0] }; if ($l -match '^\s*(State|Status)\s+(\S+)') { $fw += "$cur=$($Matches[2])" } } }
        $s.Firewall = ($fw -join ', ')
        $s.FirewallOff = [bool](@($fw | Where-Object { $_ -match '=(AUS|OFF|AUS)$' }).Count)
        $s.SecureBoot = $o.SecureBoot
        if ($s.SecureBoot -eq 'n/v') { $sbk = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled; if ($null -ne $sbk) { $s.SecureBoot = [string]([bool]$sbk) } }
        $s.Tpm = $o.Tpm
        # lokale Administratoren (SID S-1-5-32-544, sprachunabhängig)
        $adm = @()
        if (& $has 'Get-LocalGroupMember') { try { $adm = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [string]$_.Name }) } catch { } }
        if (-not $adm) {
            $grp = @(& $g Win32_Group "LocalAccount=True AND SID='S-1-5-32-544'")[0]
            if ($grp) { $adm = @(& $g Win32_GroupUser | Where-Object { $_.GroupComponent.Name -eq $grp.Name -and $_.GroupComponent.Domain -eq $grp.Domain } | ForEach-Object { "$($_.PartComponent.Domain)\$($_.PartComponent.Name)" }) }
        }
        $s.LocalAdmins = ($adm -join ', '); $s.LocalAdminCount = $adm.Count
        # lokale Konten: aktiv + Kennwort läuft nie ab (Domänencontroller haben keine)
        $acc = @(& $g Win32_UserAccount 'LocalAccount=True' | Where-Object { $_ })
        $s.IsDC = [bool]([int]$cs.DomainRole -ge 4); $s.LocalAccounts = $acc.Count
        $s.PwdNeverExpires = (@($acc | Where-Object { -not $_.Disabled -and -not $_.PasswordExpires } | ForEach-Object Name) -join ', ')
        $s.GuestEnabled = [bool](@($acc | Where-Object { $_.SID -match '-501$' -and -not $_.Disabled }).Count)
        # SMBv1-Server: der Registrierungswert fehlt im Normalfall, dann gilt die Vorgabe der Windows-Version -> wirksame Einstellung abfragen
        $s.Smb1 = ''
        if (& $has 'Get-SmbServerConfiguration') { try { $sm = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol; if ($null -ne $sm) { $s.Smb1 = [string][int][bool]$sm } } catch { } }
        if (-not $s.Smb1) { $s.Smb1 = try { [string](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction Stop).SMB1 } catch { '' } }
        $s.RdpEnabled = [bool]((Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0)
        $s.UacEnabled = [bool]((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA -ne 0)
        $s.LapsInstalled = [bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS') -or (Test-Path "$env:ProgramFiles\LAPS\CSE\AdmPwd.dll") -or (Get-Command Get-LapsADPassword -ErrorAction SilentlyContinue))
        $o.Security = [pscustomobject]$s
    }
    & $sec 'Lizenzen' {
        $lic = @(& $g SoftwareLicensingProduct "PartialProductKey IS NOT NULL" | ForEach-Object {
            $st = switch ([int]$_.LicenseStatus) { 0 { 'nicht lizenziert' } 1 { 'aktiviert' } 2 { 'Kulanzzeit (OOB)' } 3 { 'Kulanzzeit (OOT)' } 4 { 'nicht echt' } 5 { 'Benachrichtigung' } 6 { 'erweiterte Kulanz' } default { [string]$_.LicenseStatus } }
            [pscustomobject]@{ Product = [string]$_.Name; Channel = ([string]$_.Description -replace '^.*?(RETAIL|OEM\w*|VOLUME_\w+|TIMEBASED_\w+|MAK|KMS\w*).*$', '$1'); Status = $st; KeyEnd = [string]$_.PartialProductKey
                               IsWindows = ([string]$_.ApplicationID -eq '55c92734-d682-4d71-983e-d6ec3f16059f'); GraceMinutes = [int]$_.GracePeriodRemaining }
        })
        $win = @($lic | Where-Object IsWindows)[0]
        $o.WindowsActivation = if ($win) { "$($win.Status) ($($win.Channel), Schlüssel …$($win.KeyEnd))" } else { 'unbekannt' }
        $o.WindowsActivated = [bool]($win -and $win.Status -eq 'aktiviert')
        $oem = & $g SoftwareLicensingService
        $o.OemKeyInBios = [bool]($oem -and $oem.OA3xOriginalProductKey)
        $office = @($lic | Where-Object { -not $_.IsWindows -and $_.Product -match 'Office' } | ForEach-Object { "$($_.Product): $($_.Status) ($($_.Channel))" })
        $c2r = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue
        if ($c2r) { $office += "Click-to-Run: $($c2r.ProductReleaseIds) $($c2r.VersionToReport) ($($c2r.Platform), Kanal $(([string]$c2r.CDNBaseUrl -split '/')[-1]))" }
        $o.Office = @($office)
        $o.Licenses = @($lic | Select-Object Product, Channel, Status, KeyEnd)
    }
    & $sec 'Ereignisse' {
        $since = (Get-Date).AddDays(-$EventDays)
        $crit = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2; StartTime = $since } -MaxEvents 2000 -ErrorAction Stop } catch { })
        $app = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Level = 1, 2; StartTime = $since } -MaxEvents 2000 -ErrorAction Stop } catch { })
        $bsod = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; StartTime = $since } -ErrorAction Stop } catch { })
        $kp = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41; ProviderName = 'Microsoft-Windows-Kernel-Power'; StartTime = $since } -ErrorAction Stop } catch { })
        $unexp = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 6008; StartTime = $since } -ErrorAction Stop } catch { })
        $fail = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop } catch { })
        $failTop = @($fail | ForEach-Object { try { $x = [xml]$_.ToXml(); $dd = @{}; foreach ($n in $x.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }; "$($dd.TargetDomainName)\$($dd.TargetUserName) von $(if ($dd.IpAddress -and $dd.IpAddress -ne '-') { $dd.IpAddress } else { $dd.WorkstationName })" } catch { } } | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) ($($_.Count)x)" })
        $o.Events = [pscustomobject]@{
            Days = $EventDays; SystemErrors = $crit.Count; AppErrors = $app.Count; Bluescreens = $bsod.Count; KernelPower41 = $kp.Count; UnexpectedShutdowns = $unexp.Count; FailedLogons = $fail.Count
            FailedLogonTop = ($failTop -join '; ')
            LastBluescreen = $(if ($bsod) { $bsod[0].TimeCreated.ToString('s') } else { '' })
            TopErrors = @(@($crit) + @($app) | Group-Object { "$($_.LogName) | $($_.ProviderName) | $($_.Id)" } | Sort-Object Count -Descending | Select-Object -First 20 | ForEach-Object {
                $f = $_.Group[0]; [pscustomobject]@{ Log = $f.LogName; Source = $f.ProviderName; Id = $f.Id; Count = $_.Count; Last = $f.TimeCreated.ToString('s'); Message = ((([string]$f.Message) -replace '\s+', ' ').Trim() -replace '^(.{1500}).+$', '$1 …'); MessageFull = ([string]$f.Message).Trim(); Level = [string]$f.LevelDisplayName; RecordId = $f.RecordId } })
        }
    }
    # Software-Inventar (Registry, 64/32 Bit + Benutzer-Hives der angemeldeten Benutzer)
    $o.Software = @()
    if (-not $NoSoftware) {
        & $sec 'Software' {
            $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
            foreach ($sid in @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) { $paths += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" }
            $o.Software = @($(foreach ($p in $paths) {
                Get-ItemProperty $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName -and $_.ReleaseType -notin 'Update', 'Hotfix', 'Security Update' } | ForEach-Object {
                    $inst = [string]$_.InstallDate
                    [pscustomobject]@{ Name = ([string]$_.DisplayName).Trim(); Version = [string]$_.DisplayVersion; Publisher = ([string]$_.Publisher).Trim()
                        InstallDate = if ($inst -match '^\d{8}$') { "$($inst.Substring(0,4))-$($inst.Substring(4,2))-$($inst.Substring(6,2))" } else { $inst }
                        Scope = if ($p -like 'Registry::HKEY_USERS*') { 'Benutzer' } elseif ($p -like '*WOW6432Node*') { '32 Bit' } else { '64 Bit' }
                        SizeMB = if ($_.EstimatedSize) { [math]::Round([double]$_.EstimatedSize / 1024, 1) } else { $null }
                        Key = $_.PSChildName; Msi = [bool]($_.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' -and $_.WindowsInstaller -eq 1)
                        Quiet = [bool]$_.QuietUninstallString }
                }
            }) | Sort-Object Name, Version -Unique)
        }
    }
    $o.Warnings = @($warn)
    [pscustomobject]$o | ConvertTo-Json -Depth 5 -Compress
}

function Get-DUSystemDir {
    param([hashtable]$Config)
    $d = Join-Path (Get-DUVulnCacheDir $Config) 'Systems'
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $d
}

function Get-DUSystemInfo {
    <#
    .SYNOPSIS  Detailansicht je System: letzter Start, letztes Update, OS-Version/Build, CPU, RAM, Seriennummer, BIOS,
               TPM/Secure Boot, Festplatten/SSDs (Zustand, Füllstand), BitLocker, USB-Geräte, Monitore, Netzwerk, Software-Inventar.
               Ergebnis wird je Computer unter Cache\Systems\<Name>.json gespeichert (für Offline-Ansicht) und füllt die MAC-Tabelle.
    .PARAMETER Cached  Nur gespeicherte Daten lesen (kein Zugriff auf den Computer).
    .PARAMETER NoSoftware  Software-Inventar weglassen (schneller).
    .EXAMPLE   Get-DUSystemInfo -ComputerName WSCLIENT | Select-Object -ExpandProperty Volumes
    .EXAMPLE   Get-DUSystemInfo -ComputerName (Get-DUTargetComputer).Name -NoSoftware | Select ComputerName, Model, SerialNumber, RamGB, LastBoot | Out-GridView
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName, [switch]$Cached, [switch]$NoSoftware, [int]$EventDays = 0, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if ($EventDays -le 0) { $EventDays = if ($cfg.Documentation -and $cfg.Documentation.EventDays) { [int]$cfg.Documentation.EventDays } else { 7 } }
    $dir = Get-DUSystemDir $cfg
    if ($Cached) {
        foreach ($c in $ComputerName) {
            $f = Join-Path $dir "$(($c -split '\.')[0].ToUpper()).json"
            if (Test-Path $f) { $o = Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json; $o | Add-Member -NotePropertyName Source -NotePropertyValue 'gespeichert' -Force; $o }
            else { Write-DULog "$c : Systemdetails | keine gespeicherten Daten" 'WARN' }
        }
        return
    }
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock (Add-DUAvDetection $script:SystemInfoBlock) -ArgumentList $cfg.Execution.WorkDir, ([bool]$NoSoftware), ([int]$EventDays) -Credential $Credential) {
        $key = ($r.ComputerName -split '\.')[0].ToUpper()
        $f = Join-Path $dir "$key.json"
        if (-not $r.Ok) {
            Write-DULog "$($r.ComputerName) : Systemdetails | FEHLER: $($r.Error)$(if (Test-Path $f) { ' - zeige gespeicherten Stand' })" 'WARN'
            if (Test-Path $f) {
                $o = Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json
                $o | Add-Member -NotePropertyName Source -NotePropertyValue "gespeichert (offline: $($r.Error))" -Force; $o
            }
            continue
        }
        $json = [string]$r.Data
        $o = $json | ConvertFrom-Json
        if ($NoSoftware -and (Test-Path $f)) {
            # vorhandenes Inventar behalten
            try { $old = Get-Content $f -Raw -Encoding UTF8 | ConvertFrom-Json; if ($old.Software) { $o.Software = $old.Software } } catch { }
        }
        $o | ConvertTo-Json -Depth 5 | Set-Content -Path $f -Encoding UTF8
        if ($o.Nics) { Save-DUMacAddress -Config $cfg -ComputerName $key -Nics $o.Nics -Source 'System' }
        $sys = @($o.Volumes | Where-Object { -not $_.Removable } | ForEach-Object { "$($_.Drive) $($_.UsedPct) %" }) -join ', '
        Write-DULog "$($r.ComputerName) : Systemdetails | $($o.Manufacturer) $($o.Model), SN $($o.SerialNumber), $($o.OS) $($o.OSVersion) ($($o.OSBuild)), RAM $($o.RamGB) GB, belegt $sys, letzter Start $($o.LastBoot -replace 'T', ' '), $(@($o.Software).Count) Programme" 'OK'
        foreach ($w in @($o.Warnings)) { if ($w) { Write-DULog "$($r.ComputerName) : Systemdetails | Hinweis (Teil übersprungen) - $w" 'WARN' } }
        $o | Add-Member -NotePropertyName Source -NotePropertyValue 'live' -Force
        $o
    }
}

function Export-DUSystemReport {
    <#
    .SYNOPSIS  Erzeugt einen HTML-Bericht der Systemdetails (ein oder mehrere Computer, aus dem gespeicherten Stand bzw. -Refresh live).
    .EXAMPLE   Export-DUSystemReport -ComputerName WSCLIENT -Refresh -Open
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [switch]$Refresh, [string]$Path, [switch]$Open, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $dir = Get-DUSystemDir $cfg
    if (-not $ComputerName) { $ComputerName = @(Get-ChildItem $dir -Filter *.json | ForEach-Object BaseName) }
    $data = @(if ($Refresh) { Get-DUSystemInfo -ComputerName $ComputerName -Config $cfg -Credential $Credential } else { Get-DUSystemInfo -ComputerName $ComputerName -Config $cfg -Cached })
    if (-not $data) { throw 'Keine Systemdaten vorhanden (erst Get-DUSystemInfo ausführen).' }
    $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $tbl = { param($rows, $cols)
        if (-not @($rows).Count) { return '<p class="m">-</p>' }
        $h = '<table><tr>' + (($cols | ForEach-Object { "<th>$(& $enc $_)</th>" }) -join '') + '</tr>'
        foreach ($r in $rows) { $h += '<tr>' + (($cols | ForEach-Object { "<td>$(& $enc $r.$_)</td>" }) -join '') + '</tr>' }
        $h + '</table>' }
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append(@"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>WinDomain Toolkit - Systemdetails</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}h1{color:#1f4e79}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:32px}
h3{color:#1f4e79;margin-bottom:4px}table{border-collapse:collapse;margin:4px 0 12px;font-size:13px}td,th{border:1px solid #ccc;padding:3px 8px;text-align:left;vertical-align:top}
th{background:#eef3f8}.kv td:first-child{font-weight:600;background:#f7f7f7;width:180px}.bar{background:#e5e5e5;width:120px;height:10px;display:inline-block}
.bar i{display:block;height:10px}.m{color:#888}
@media print{body{margin:0;font-size:11px}h2{page-break-before:always;-webkit-print-color-adjust:exact;print-color-adjust:exact}h2:first-of-type{page-break-before:auto}
table{font-size:10px;page-break-inside:auto}tr{page-break-inside:avoid}th,.bar i{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
@page{size:A4;margin:12mm}</style></head><body><h1>Systemdetails</h1><p class="m">Erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') - $($data.Count) System(e)</p>
"@)
    foreach ($o in $data | Sort-Object ComputerName) {
        $cpu = @($o.Cpu | ForEach-Object { "$($_.Name) ($($_.Cores) Kerne/$($_.Threads) Threads)" }) -join '; '
        $kv = [ordered]@{ 'Stand' = "$($o.Collected -replace 'T', ' ') ($($o.Source))"; 'Hersteller / Modell' = "$($o.Manufacturer) $($o.Model)"; 'Seriennummer' = $o.SerialNumber
            'BIOS' = "$($o.BiosVendor) $($o.BiosVersion) ($($o.BiosDate)), $($o.BiosMode), Secure Boot: $($o.SecureBoot)"; 'TPM' = $o.Tpm
            'Betriebssystem' = "$($o.OS) $($o.OSVersion), Build $($o.OSBuild), $($o.OSArch), installiert $($o.OSInstallDate)"
            'Letzter Start' = "$($o.LastBoot -replace 'T', ' ') (Laufzeit $($o.UptimeHours) h)"; 'Neustart ausstehend' = $(if ($o.RebootPending) { $o.RebootPending } else { 'nein' })
            'Letztes Update' = $o.LastUpdate; 'Letzter Hotfix' = $o.LastHotfix; 'Letzter DomainUpdate-Lauf' = ($o.LastDomainUpdate -replace 'T', ' ')
            'Angemeldet' = (@($o.Users) -join ', '); 'CPU' = $cpu; 'RAM' = "$($o.RamGB) GB (frei $($o.RamFreeGB) GB), $(@($o.RamModules).Count) von $($o.RamSlots) Steckplätzen belegt"
            'Grafik' = (@($o.Gpu) -join '; '); 'Monitore' = (@($o.Monitors) -join '; '); 'Defender' = $o.Defender; 'Virenschutz' = (Get-DUSecurityText $o).Virenschutz }
        [void]$sb.Append("<h2>$(& $enc $o.ComputerName)</h2><table class=`"kv`">")
        foreach ($k in $kv.Keys) { [void]$sb.Append("<tr><td>$(& $enc $k)</td><td>$(& $enc $kv[$k])</td></tr>") }
        [void]$sb.Append('</table><h3>Laufwerke</h3><table><tr><th>LW</th><th>Name</th><th>Größe GB</th><th>Frei GB</th><th>Belegt</th><th>BitLocker</th></tr>')
        foreach ($v in @($o.Volumes)) {
            $c = if ($v.UsedPct -ge 90) { '#c00000' } elseif ($v.UsedPct -ge 75) { '#e0a000' } else { '#2e7d32' }
            [void]$sb.Append("<tr><td>$(& $enc $v.Drive)</td><td>$(& $enc $v.Label)</td><td>$($v.SizeGB)</td><td>$($v.FreeGB)</td><td><span class=`"bar`"><i style=`"width:$([int]$v.UsedPct)%;background:$c`"></i></span> $($v.UsedPct) %</td><td>$(& $enc $v.BitLocker)</td></tr>")
        }
        [void]$sb.Append('</table><h3>Festplatten / SSDs</h3>' + (& $tbl @($o.Disks) @('Model', 'Type', 'Bus', 'SizeGB', 'Health', 'WearPct', 'TempC', 'Serial')))
        [void]$sb.Append('<h3>RAM-Module</h3>' + (& $tbl @($o.RamModules) @('Slot', 'GB', 'MHz', 'Manufacturer', 'PartNumber')))
        [void]$sb.Append('<h3>Netzwerk</h3>' + (& $tbl @($o.Network) @('Name', 'Mac', 'IP', 'Gateway', 'Dns', 'Dhcp')))
        [void]$sb.Append('<h3>USB-Geräte</h3>' + (& $tbl @($o.Usb) @('Class', 'Name', 'Manufacturer', 'Status')))
        [void]$sb.Append("<h3>Software ($(@($o.Software).Count))</h3>" + (& $tbl @($o.Software) @('Name', 'Version', 'Publisher', 'InstallDate', 'Scope')))
    }
    [void]$sb.Append('</body></html>')
    if (-not $Path) {
        $rd = $cfg.Reporting.OutputPath; if (-not (Test-Path $rd)) { New-Item -ItemType Directory -Path $rd -Force | Out-Null }
        $Path = Join-Path $rd ("Systemdetails_{0}_{1}.html" -f $(if ($data.Count -eq 1) { $data[0].ComputerName } else { 'Alle' }), (Get-Date -Format 'yyyyMMdd_HHmm'))
    }
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object Text.UTF8Encoding($true)))
    Write-DULog "Systembericht: $Path" 'OK'
    if ($Open) { Start-Process $Path }
    Get-Item $Path
}


# =============================================================================
# Software remote installieren / deinstallieren
# =============================================================================
function ConvertTo-DUPdf {
    # HTML -> PDF über Edge/Chrome im Headless-Modus (keine Zusatzsoftware nötig).
    # Edge übergibt oft an einen Kindprozess und beendet den Startprozess sofort mit Code 0 -> auf die Datei warten (pollen).
    param([Parameter(Mandatory)][string]$HtmlPath, [Parameter(Mandatory)][string]$PdfPath, [int]$TimeoutSec = 120)
    $cand = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
              "$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
              "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")
    $exes = @($cand | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
    if (-not $exes) { $exes = @((Get-Command msedge.exe, chrome.exe -ErrorAction SilentlyContinue).Source) }
    if (-not $exes) { throw 'Kein Microsoft Edge/Chrome gefunden - PDF nicht möglich. Alternativ den HTML-Bericht öffnen und mit Strg+P als PDF drucken.' }
    $full = (Resolve-Path -LiteralPath $HtmlPath).Path
    $uri = 'file:///' + ((@(($full -replace '\\', '/').TrimStart('/') -split '/') | ForEach-Object { [Uri]::EscapeDataString($_) -replace '%3A', ':' }) -join '/')
    $PdfPath = [IO.Path]::GetFullPath($PdfPath)
    # in ein kurzes Temp-Verzeichnis drucken (keine Sonderzeichen/Leerzeichen), danach verschieben
    $work = Join-Path ([IO.Path]::GetTempPath()) ("DUpdf" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $tmpPdf = Join-Path $work 'out.pdf'
    Remove-Item -LiteralPath $PdfPath -Force -ErrorAction SilentlyContinue
    $tried = @()
    $own = { param($exe, $prof) try { @(Get-CimInstance Win32_Process -Filter "Name='$([IO.Path]::GetFileName($exe))'" -ErrorAction Stop | Where-Object { $_.CommandLine -like "*$prof*" }) } catch { @() } }
    try {
        foreach ($exe in $exes) {
            foreach ($mode in '--headless=new', '--headless') {
                $prof = Join-Path $work ("p" + $tried.Count)
                $a = @($mode, '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-sync',
                       '--disable-features=msEdgeStartupBoost,msImplicitSignin', '--no-pdf-header-footer', '--run-all-compositor-stages-before-draw',
                       '--virtual-time-budget=5000', "--user-data-dir=`"$prof`"", "--print-to-pdf=`"$tmpPdf`"", "`"$uri`"")
                $sp = @{ FilePath = $exe; ArgumentList = $a; PassThru = $true }; if ($IsWindows -ne $false) { $sp.WindowStyle = 'Hidden' }
                $p = Start-Process @sp
                $sw = [Diagnostics.Stopwatch]::StartNew()
                [void]$p.WaitForExit($TimeoutSec * 1000)
                # Datei kann nach Prozessende noch entstehen (Kindprozess) -> pollen, bis Größe stabil
                $last = -1
                while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
                    if (Test-Path -LiteralPath $tmpPdf) {
                        $len = (Get-Item -LiteralPath $tmpPdf).Length
                        if ($len -gt 0 -and $len -eq $last) { break }
                        $last = $len
                    }
                    elseif ($p.HasExited -and $sw.Elapsed.TotalSeconds -gt 45 -and -not (& $own $exe $prof)) { break }
                    Start-Sleep -Milliseconds 700
                }
                # eigene Headless-Prozesse aufräumen
                & $own $exe $prof | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
                $tried += "$([IO.Path]::GetFileName($exe)) $mode (Code $(if ($p.HasExited) { $p.ExitCode } else { 'läuft' }), $([int]$sw.Elapsed.TotalSeconds) s)"
                if ((Test-Path -LiteralPath $tmpPdf) -and (Get-Item -LiteralPath $tmpPdf).Length -gt 0) {
                    Move-Item -LiteralPath $tmpPdf -Destination $PdfPath -Force
                    Write-DULog "PDF erstellt: $PdfPath" 'OK'
                    return (Get-Item -LiteralPath $PdfPath)
                }
            }
        }
    }
    finally { Start-Sleep -Milliseconds 300; Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    throw "PDF wurde nicht erzeugt (versucht: $($tried -join '; ')). Der HTML-Bericht liegt daneben und kann mit Strg+P als PDF gedruckt werden."
}

function Export-DUSystemData {
    <#
    .SYNOPSIS  Exportiert Systemdetails für einen, mehrere oder alle Rechner: HTML-Bericht und/oder CSV-Paket für Excel
               (Übersicht je Rechner + Laufwerke, Festplatten, RAM, USB, Netzwerk, Software je Zeile) und/oder JSON.
    .PARAMETER All      Alle Rechner, für die Systemdetails gespeichert sind (Cache\Systems).
    .PARAMETER Refresh  Vorher live neu abfragen (sonst gespeicherter Stand).
    .PARAMETER Format   Html, Csv, Json, Pdf (mehrere möglich). Standard: Html + Csv. PDF entsteht aus dem HTML-Bericht über
                        Microsoft Edge (headless, ist auf Windows 11 und Server 2025 vorhanden), ersatzweise Google Chrome.
    .EXAMPLE   Export-DUSystemData -ComputerName PC00 -Open
    .EXAMPLE   Export-DUSystemData -All -Format Csv -Path D:\Inventar
    .PARAMETER IncludeDomain  Zusätzlich die Netzwerk- und Domänen-Dokumentation (Unterordner Netzwerk_Domaene).
    #>
    [CmdletBinding()]
    param([string[]]$ComputerName, [switch]$All, [switch]$Refresh, [ValidateSet('Html', 'Csv', 'Json', 'Pdf')][string[]]$Format = @('Html', 'Csv'),
          [switch]$IncludeDomain, [switch]$NoNetworkScan, [string]$Path, [switch]$Open, [string]$ConfigPath, [hashtable]$Config, [pscredential]$Credential)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $dir = Get-DUSystemDir $cfg
    if ($All -or -not $ComputerName) { $ComputerName = @(Get-ChildItem $dir -Filter *.json | ForEach-Object BaseName) }
    if (-not $ComputerName) { throw 'Keine Systemdaten gespeichert - erst Systemdetails erfassen.' }
    $data = @(if ($Refresh) { Get-DUSystemInfo -ComputerName $ComputerName -Config $cfg -Credential $Credential } else { Get-DUSystemInfo -ComputerName $ComputerName -Config $cfg -Cached })
    if (-not $data) { throw 'Keine Systemdaten vorhanden (erst Systemdetails erfassen).' }
    $label = if ($data.Count -eq 1) { $data[0].ComputerName } elseif ($All) { 'Alle' } else { "$($data.Count)-Rechner" }
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Systemdetails_{0}_{1}" -f $label, (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    $fd = { param($v) if ($v -is [datetime]) { $v.ToString('yyyy-MM-dd HH:mm') } else { ([string]$v -replace 'T', ' ') -replace '(\d\d:\d\d):\d\d$', '$1' } }
    $csv = { param($rows, $name) $f = Join-Path $Path "$name.csv"; @($rows) | Export-Csv -Path $f -Delimiter ';' -NoTypeInformation -Encoding UTF8; $f }
    if ('Csv' -in $Format) {
        $ov = foreach ($o in $data) {
            [pscustomobject][ordered]@{
                Computer = $o.ComputerName; Stand = (& $fd $o.Collected); Quelle = $o.Source; Hersteller = $o.Manufacturer; Modell = $o.Model; Seriennummer = $o.SerialNumber
                BIOS = "$($o.BiosVendor) $($o.BiosVersion)"; BIOSDatum = $o.BiosDate; Firmware = $o.BiosMode; SecureBoot = $o.SecureBoot; TPM = $o.Tpm
                OS = $o.OS; OSVersion = $o.OSVersion; Build = $o.OSBuild; OSInstalliert = $o.OSInstallDate
                LetzterStart = (& $fd $o.LastBoot); LaufzeitStd = $o.UptimeHours; NeustartAusstehend = $o.RebootPending
                LetztesUpdate = $o.LastUpdate; LetzterHotfix = $o.LastHotfix; LetzterDomainUpdateLauf = (& $fd $o.LastDomainUpdate)
                Angemeldet = (@($o.Users) -join ', '); CPU = (@($o.Cpu | ForEach-Object Name) -join '; '); Kerne = (@($o.Cpu) | Measure-Object Cores -Sum).Sum
                RAM_GB = $o.RamGB; RAM_Module = @($o.RamModules).Count; RAM_Steckplaetze = $o.RamSlots
                Laufwerke = (@($o.Volumes | Where-Object { -not $_.Removable -or $_.Removable -eq 'False' } | ForEach-Object { "$($_.Drive) $($_.UsedPct)% ($($_.FreeGB) GB frei)" }) -join '; ')
                Datentraeger = (@($o.Disks | ForEach-Object { "$($_.Model) $($_.SizeGB) GB $($_.Type) $($_.Health)" }) -join '; ')
                IP = (@($o.Nics | ForEach-Object IP) -join ', '); MAC = (@($o.Nics | ForEach-Object Mac) -join ', ')
                Defender = $o.Defender; Programme = @($o.Software).Count; USB_Geraete = @($o.Usb).Count
            }
        }
        $files += & $csv $ov '01_Uebersicht'
        $files += & $csv @(foreach ($o in $data) { foreach ($v in @($o.Volumes)) { [pscustomobject]@{ Computer = $o.ComputerName; Laufwerk = $v.Drive; Name = $v.Label; Dateisystem = $v.FileSystem; GroesseGB = $v.SizeGB; FreiGB = $v.FreeGB; BelegtProzent = $v.UsedPct; Wechseldatentraeger = $v.Removable; BitLocker = $v.BitLocker } } }) '02_Laufwerke'
        $files += & $csv @(foreach ($o in $data) { foreach ($d in @($o.Disks)) { [pscustomobject]@{ Computer = $o.ComputerName; Modell = $d.Model; Typ = $d.Type; Bus = $d.Bus; GroesseGB = $d.SizeGB; Zustand = $d.Health; AbnutzungProzent = $d.WearPct; TempC = $d.TempC; Betriebsstunden = $d.PowerOnHours; Seriennummer = $d.Serial; Firmware = $d.Firmware } } }) '03_Festplatten'
        $files += & $csv @(foreach ($o in $data) { foreach ($r in @($o.RamModules)) { [pscustomobject]@{ Computer = $o.ComputerName; Steckplatz = $r.Slot; GB = $r.GB; MHz = $r.MHz; Hersteller = $r.Manufacturer; Teilenummer = $r.PartNumber } } }) '04_RAM'
        $files += & $csv @(foreach ($o in $data) { foreach ($u in @($o.Usb)) { [pscustomobject]@{ Computer = $o.ComputerName; Klasse = $u.Class; Geraet = $u.Name; Hersteller = $u.Manufacturer; Status = $u.Status; Instanz = $u.InstanceId } } }) '05_USB'
        $files += & $csv @(foreach ($o in $data) { foreach ($n in @($o.Network)) { [pscustomobject]@{ Computer = $o.ComputerName; Adapter = $n.Name; MAC = $n.Mac; IP = $n.IP; Praefix = $n.Prefix; Gateway = $n.Gateway; DNS = $n.Dns; DHCP = $n.Dhcp } } }) '06_Netzwerk'
        $files += & $csv @(foreach ($o in $data) { foreach ($x in @($o.Software)) { [pscustomobject]@{ Computer = $o.ComputerName; Programm = $x.Name; Version = $x.Version; Hersteller = $x.Publisher; Installiert = $x.InstallDate; Bereich = $x.Scope; MB = $x.SizeMB } } }) '07_Software'
    }
    if ('Json' -in $Format) {
        $f = Join-Path $Path 'Systemdetails.json'; ConvertTo-Json -InputObject @($data) -Depth 6 | Set-Content -Path $f -Encoding UTF8; $files += $f
    }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $html = (Export-DUSystemReport -ComputerName @($data.ComputerName) -Config $cfg -Path (Join-Path $Path 'Systemdetails.html')).FullName
        if ('Html' -in $Format) { $files += $html }
        if ('Pdf' -in $Format) {
            $pdfOk = $false
            try { $files += (ConvertTo-DUPdf -HtmlPath $html -PdfPath (Join-Path $Path 'Systemdetails.pdf')).FullName; $pdfOk = $true }
            catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' }
            if ('Html' -notin $Format) { if ($pdfOk) { Remove-Item -LiteralPath $html -Force -ErrorAction SilentlyContinue } else { $files += $html } }
        }
    }
    if ($IncludeDomain) {
        try {
            $hasDoc = Test-Path (Join-Path (Join-Path (Get-DUVulnCacheDir $cfg) 'Domain') 'domain.json')
            Export-DUDomainDoc -Config $cfg -Refresh:($Refresh -or -not $hasDoc) -NoNetworkScan:$NoNetworkScan -Format $Format -Path (Join-Path $Path 'Netzwerk_Domaene') | Out-Null
        }
        catch { Write-DULog "Netzwerk-/Domänen-Doku: $($_.Exception.Message)" 'WARN' }
    }
    Write-DULog "Systemdetails exportiert: $($data.Count) Rechner, $(@($files).Count) Dateien in $Path" 'OK'
    if ($Open) { Start-Process explorer.exe -ArgumentList "`"$Path`"" }
    Get-Item $Path
}

function Find-DUSoftware {
    <#
    .SYNOPSIS  Sucht Pakete im winget-Katalog (auf diesem Rechner). Ergebnis: Name, Id, Version.
    .EXAMPLE   Find-DUSoftware firefox
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Query, [int]$Max = 50)
    $winget = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source
    if (-not $winget) { throw 'winget ist auf diesem Rechner nicht verfügbar (App-Installer aus dem Store bzw. auf Server 2025 nachinstallieren).' }
    $lines = @(& $winget search $Query --source winget --accept-source-agreements --disable-interactivity 2>&1 | ForEach-Object { [string]$_ })
    ConvertFrom-DUWingetSearch -Lines $lines -Max $Max
}
function ConvertFrom-DUWingetSearch {
    param([string[]]$Lines, [int]$Max = 50)
    $lines = $Lines
    # Tabellenkopf über die Trennlinie finden (sprachunabhängig), Spalten anhand der Kopfpositionen schneiden
    $sep = -1
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^-{10,}\s*$') { $sep = $i; break } }
    if ($sep -lt 1) { return }
    $head = $lines[$sep - 1] -replace '^.*\r', ''
    $starts = @([regex]::Matches($head, '(?<=^|\s)\S') | ForEach-Object Index)
    if ($starts.Count -lt 3) { return }
    $n = 0
    foreach ($l in $lines[($sep + 1)..($lines.Count - 1)]) {
        if (-not $l.Trim() -or $l.Length -lt $starts[2]) { continue }
        $cut = { param($a, $b) if ($a -ge $l.Length) { '' } elseif ($b -and $b -le $l.Length) { $l.Substring($a, $b - $a).Trim() } else { $l.Substring($a).Trim() } }
        $name = & $cut $starts[0] $starts[1]; $id = & $cut $starts[1] $starts[2]
        $ver = & $cut $starts[2] $(if ($starts.Count -gt 3) { $starts[3] })
        if ($id -and $id -notmatch '\s') { [pscustomobject]@{ Name = $name; Id = $id; Version = $ver }; $n++ }
        if ($n -ge $Max) { break }
    }
}

function Install-DUSoftware {
    <#
    .SYNOPSIS  Installiert (oder aktualisiert) winget-Pakete gezielt auf ausgewählten Computern - als SYSTEM über den Worker,
               über den Server-Cache (Fallback: Client lädt selbst). Kein Neustart, keine Windows Updates.
    .EXAMPLE   Install-DUSoftware -ComputerName WSCLIENT,DESKTOP10 -Id 7zip.7zip, Notepad++.Notepad++
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string[]]$ComputerName, [Parameter(Mandatory)][string[]]$Id, [switch]$NoCache, [string]$ConfigPath, [pscredential]$Credential, [switch]$PassThru)
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "Software installieren: $($Id -join ', ')")) { return }
    $p = @{ ComputerName = $ComputerName; InstallIds = $Id; IgnoreBusy = $false; RunLabel = "Software: $($Id -join ', ')"; Confirm = $false }
    if ($NoCache) { $p.NoCache = $true }
    if ($ConfigPath) { $p.ConfigPath = $ConfigPath }
    if ($Credential) { $p.Credential = $Credential }
    if ($PassThru) { $p.PassThru = $true }
    Invoke-DomainUpdate @p
}

$script:SoftwareUninstallScript = @'
param([string]$OutFile)
$ids = @(__IDS__)
$res = @()
$winget = $null
$wp = Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1
if ($wp) { $winget = $wp.FullName }
$keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
$reg = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object DisplayName)
foreach ($x in $ids) {
    $r = [ordered]@{ Item = $x; Method = ''; ExitCode = $null; Result = ''; RebootRequired = $false }
    try {
        $done = $false
        # 1) winget-Id (enthält einen Punkt, kein Leerzeichen)
        if ($winget -and $x -match '^[^\s\\{]+\.[^\s]+$') {
            & $winget list --id $x --exact --accept-source-agreements --disable-interactivity 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                & $winget uninstall --id $x --exact --silent --accept-source-agreements --disable-interactivity --force 2>&1 | Out-Null
                $r.Method = 'winget'; $r.ExitCode = $LASTEXITCODE; $done = $true
                $r.Result = if ($LASTEXITCODE -eq 0) { 'Succeeded' } else { 'winget Fehler 0x{0:X8}' -f $LASTEXITCODE }
            }
        }
        # 2) Registry: Schlüssel (MSI-ProductCode) oder Anzeigename
        if (-not $done -or $r.Result -ne 'Succeeded') {
            $hit = @($reg | Where-Object { $_.PSChildName -eq $x -or $_.DisplayName -eq $x })
            if (-not $hit) { $hit = @($reg | Where-Object { $_.DisplayName -like "*$x*" }) }
            if ($hit.Count -gt 1) { $r.Result = "mehrdeutig: $(($hit.DisplayName | Select-Object -First 5) -join '; ')"; $res += [pscustomobject]$r; continue }
            if (-not $hit -and -not $done) { $r.Result = 'nicht gefunden'; $res += [pscustomobject]$r; continue }
            if ($hit) {
                $h = $hit[0]
                if ($h.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$' -and ($h.WindowsInstaller -eq 1 -or $h.UninstallString -match '(?i)msiexec')) {
                    $p = Start-Process msiexec.exe -ArgumentList "/x $($h.PSChildName) /qn /norestart" -Wait -PassThru
                    $r.Method = 'msiexec'; $r.ExitCode = $p.ExitCode
                }
                elseif ($h.QuietUninstallString) {
                    $p = Start-Process cmd.exe -ArgumentList "/c `"$($h.QuietUninstallString)`"" -Wait -PassThru -WindowStyle Hidden
                    $r.Method = 'QuietUninstallString'; $r.ExitCode = $p.ExitCode
                }
                elseif ($h.UninstallString) {
                    # gängige Schalter für Inno/NSIS ergänzen
                    $u = [string]$h.UninstallString
                    $sw = if ($u -match '(?i)unins\d*\.exe') { '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' } elseif ($u -match '(?i)uninst(all)?[^\\]*\.exe') { '/S' } else { '' }
                    if (-not $sw) { $r.Result = "kein stiller Deinstallationsbefehl bekannt ($u)"; $res += [pscustomobject]$r; continue }
                    $p = Start-Process cmd.exe -ArgumentList "/c `"$u $sw`"" -Wait -PassThru -WindowStyle Hidden
                    $r.Method = 'UninstallString'; $r.ExitCode = $p.ExitCode
                }
                $r.Result = switch ($r.ExitCode) { 0 { 'Succeeded' } 1641 { 'Succeeded'; $r.RebootRequired = $true } 3010 { 'Succeeded'; $r.RebootRequired = $true } 1605 { 'nicht installiert' } default { "Fehler $($r.ExitCode)" } }
                $r.Item = "$x ($($h.DisplayName))"
            }
        }
    }
    catch { $r.Result = "Fehler: $($_.Exception.Message)" }
    $res += [pscustomobject]$r
}
ConvertTo-Json -InputObject @($res) -Depth 4 | Set-Content -Path $OutFile -Encoding UTF8
'@

function Uninstall-DUSoftware {
    <#
    .SYNOPSIS  Deinstalliert Software remote als SYSTEM: per winget-Id, MSI-ProductCode oder Anzeigename
               (Reihenfolge: winget -> msiexec /x -> QuietUninstallString -> UninstallString mit Inno/NSIS-Schaltern). Kein Neustart.
    .EXAMPLE   Uninstall-DUSoftware -ComputerName WSCLIENT -Name 7zip.7zip
    .EXAMPLE   Uninstall-DUSoftware -ComputerName WSCLIENT -Name '{23170F69-40C1-2702-2409-000001000000}', 'Notepad++'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string[]]$ComputerName, [Parameter(Mandatory)][string[]]$Name, [int]$TimeoutMinutes = 30, [string]$ConfigPath, [pscredential]$Credential)
    $cfg = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "Software deinstallieren: $($Name -join ', ')")) { return }
    $lit = ($Name | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ', '
    $text = $script:SoftwareUninstallScript.Replace('__IDS__', $lit)
    Write-DULog "Deinstalliere $($Name -join ', ') auf $(@($ComputerName).Count) Computern ..."
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:SystemTaskBlock -Credential $Credential `
                    -ArgumentList $text, 'SoftwareUninstall', $TimeoutMinutes, $cfg.Execution.WorkDir) {
        if (-not $r.Ok) {
            Write-DULog "$($r.ComputerName) : Software | Deinstallation FEHLER: $($r.Error)" 'ERROR'
            [pscustomobject]@{ ComputerName = $r.ComputerName; Item = ($Name -join ', '); Method = ''; Result = $r.Error; RebootRequired = $false }; continue
        }
        $d = @(try { $r.Data | ConvertFrom-Json } catch { [pscustomobject]@{ Item = ($Name -join ', '); Result = "Antwort unlesbar: $($r.Data)" } })
        foreach ($x in $d) {
            if ($x.Result -and -not $x.Item) { $x = [pscustomobject]@{ Item = ($Name -join ', '); Method = ''; Result = $x.Result; RebootRequired = $false } }
            $ok = $x.Result -eq 'Succeeded'
            Write-DULog "$($r.ComputerName) : Software | Deinstallation $($x.Item): $($x.Result)$(if ($x.Method) { " [$($x.Method)]" })$(if ($x.RebootRequired) { ', Neustart nötig' })" $(if ($ok) { 'OK' } else { 'WARN' })
            [pscustomobject]@{ ComputerName = $r.ComputerName; Item = $x.Item; Method = $x.Method; Result = $x.Result; RebootRequired = [bool]$x.RebootRequired }
        }
    }
}

# =============================================================================
# RSAT-Verwaltungstools installieren (Update-Server oder Admin-Client)
# =============================================================================
$script:RsatBlock = {
    param([string[]]$Tools)
    $map = @{
        DHCP = @{ Feature = 'RSAT-DHCP';          Cap = 'Rsat.DHCP.Tools~~~~0.0.1.0';                  Name = 'DHCP-Verwaltung' }
        AD   = @{ Feature = 'RSAT-AD-PowerShell'; Cap = 'Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'; Name = 'Active Directory (PowerShell + Konsolen)' }
        GPO  = @{ Feature = 'GPMC';               Cap = 'Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0'; Name = 'Gruppenrichtlinienverwaltung' }
        DNS  = @{ Feature = 'RSAT-DNS-Server';    Cap = 'Rsat.Dns.Tools~~~~0.0.1.0';                   Name = 'DNS-Verwaltung' }
    }
    $isServer = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
    foreach ($t in $Tools) {
        $e = $map[$t]; if (-not $e) { continue }
        $r = [ordered]@{ Tool = $t; Name = $e.Name; Result = ''; Method = '' }
        try {
            if ($isServer) {
                $r.Method = "Install-WindowsFeature $($e.Feature)"
                $f = Get-WindowsFeature -Name $e.Feature
                if ($f.Installed) { $r.Result = 'bereits installiert' }
                else { $x = Install-WindowsFeature -Name $e.Feature -IncludeAllSubFeature -ErrorAction Stop; $r.Result = if ($x.Success) { 'installiert' } else { "fehlgeschlagen ($($x.ExitCode))" } }
            }
            else {
                $r.Method = "Add-WindowsCapability $($e.Cap)"
                $c = Get-WindowsCapability -Online -Name $e.Cap
                if ($c.State -eq 'Installed') { $r.Result = 'bereits installiert' }
                else { Add-WindowsCapability -Online -Name $e.Cap -ErrorAction Stop | Out-Null; $r.Result = 'installiert' }
            }
        }
        catch { $r.Result = "Fehler: $($_.Exception.Message)" }
        [pscustomobject]$r
    }
}
function Install-DURsatTools {
    <#
    .SYNOPSIS  Installiert die RSAT-Verwaltungstools (DHCP, AD, Gruppenrichtlinien, DNS) auf diesem Rechner oder auf
               Admin-Clients. Windows Server: Install-WindowsFeature, Windows 11: Add-WindowsCapability (lädt von Windows Update,
               Internet nötig, dauert einige Minuten). Kein Neustart.
    .EXAMPLE   Install-DURsatTools                                  # dieser Rechner, alle Tools
    .EXAMPLE   Install-DURsatTools -ComputerName ADMIN-PC -Tools DHCP
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]]$ComputerName = @($env:COMPUTERNAME), [ValidateSet('DHCP', 'AD', 'GPO', 'DNS')][string[]]$Tools = @('DHCP', 'AD', 'GPO', 'DNS'), [pscredential]$Credential)
    if (-not $PSCmdlet.ShouldProcess(($ComputerName -join ', '), "RSAT installieren: $($Tools -join ', ')")) { return }
    Write-DULog "Installiere RSAT-Tools ($($Tools -join ', ')) auf $($ComputerName -join ', ') - auf Windows 11 kann das einige Minuten dauern ..."
    foreach ($r in Invoke-DUOnTargets -ComputerName $ComputerName -ScriptBlock $script:RsatBlock -ArgumentList (, [string[]]$Tools) -Credential $Credential) {
        if (-not $r.Ok) { Write-DULog "$($r.ComputerName) : RSAT | FEHLER: $($r.Error)" 'ERROR'; continue }
        foreach ($x in @($r.Data)) {
            Write-DULog "$($r.ComputerName) : RSAT | $($x.Name): $($x.Result)" $(if ($x.Result -like 'Fehler*' -or $x.Result -like 'fehl*') { 'ERROR' } else { 'OK' })
            [pscustomobject]@{ ComputerName = $r.ComputerName; Tool = $x.Tool; Name = $x.Name; Result = $x.Result; Method = $x.Method }
        }
    }
}

. (Join-Path $PSScriptRoot 'Private\DomainDoc.ps1')
. (Join-Path $PSScriptRoot 'Private\SubnetScan.ps1')
. (Join-Path $PSScriptRoot 'Private\AvDetect.ps1')
. (Join-Path $PSScriptRoot 'Private\Extras.ps1')
. (Join-Path $PSScriptRoot 'Private\Policy.ps1')
. (Join-Path $PSScriptRoot 'Private\Users.ps1')
. (Join-Path $PSScriptRoot 'Private\Printers.ps1')
. (Join-Path $PSScriptRoot 'Private\Hygiene.ps1')
. (Join-Path $PSScriptRoot 'Private\HygieneScripts.ps1')
. (Join-Path $PSScriptRoot 'Private\NetworkMap.ps1')
. (Join-Path $PSScriptRoot 'Private\GpoBaseline.ps1')
. (Join-Path $PSScriptRoot 'Private\DeviceHygiene.ps1')
. (Join-Path $PSScriptRoot 'Private\PrinterHygiene.ps1')
. (Join-Path $PSScriptRoot 'Private\NetDeviceHygiene.ps1')
. (Join-Path $PSScriptRoot 'Private\Monitoring.ps1')
. (Join-Path $PSScriptRoot 'Private\Security.ps1')
. (Join-Path $PSScriptRoot 'Private\ClientSetup.ps1')
. (Join-Path $PSScriptRoot 'Private\PowerGuard.ps1')
. (Join-Path $PSScriptRoot 'Private\Approvals.ps1')
. (Join-Path $PSScriptRoot 'Private\LocalEdition.ps1')
. (Join-Path $PSScriptRoot 'Private\SelfUpdate.ps1')
. (Join-Path $PSScriptRoot 'Private\LogAnalysis.ps1')
. (Join-Path $PSScriptRoot 'Private\OwnScripts.ps1')
. (Join-Path $PSScriptRoot 'Private\ExposureBlocks.ps1')
. (Join-Path $PSScriptRoot 'Private\Exposure.ps1')
. (Join-Path $PSScriptRoot 'Private\AdBackup.ps1')

Export-ModuleMember -Function New-DURdpFile, Stop-DUWorkerRun, Import-DUConfig, Get-DUTargetComputer, Test-DUReachability, Invoke-DomainUpdate, Export-DUReport,
    Install-DUWorker, Uninstall-DUWorker, Get-DUWorkerStatus, Publish-DUWorkerPackage, Import-DUResult,
    Enable-DUWinRMGpo, Enable-DUWinRMRemote, Set-DURebootSchedule, Get-DURebootSchedule, Clear-DURebootSchedule,
    Get-DUInstallActivity, Get-DUBlockedUpdate, Block-DUUpdate, Unblock-DUUpdate, Uninstall-DUUpdate, Get-DUUpdateHistory,
    Reset-DUUpdateCache, Update-DUVulnFeed, Add-DUVulnPriority, Send-DUWakeOnLan, Send-DUNotification, Get-DURing, Invoke-DURing,
    Register-DURingSchedule, Unregister-DURingSchedule, New-DUServiceAccount, Set-DUScriptSignature, Enable-DUWinRMHttps,
    Get-DUCompliance, Export-DUComplianceReport, Initialize-DUCache, Sync-DUCache, Get-DUCacheStatus,
    Restart-DUComputer, Stop-DUComputer, Get-DUMacTable, Update-DUMacTableFromDhcp, Update-DUMacTableFromNeighbor, Set-DUMacEntry, Remove-DUMacEntry,
    Save-DUMacTable, Export-DUMacTable, Import-DUMacTable, Get-DUSystemInfo, Export-DUSystemReport, Export-DUSystemData, Find-DUSoftware, Install-DUSoftware, Uninstall-DUSoftware, Install-DURsatTools,
    Get-DUDomainDoc, Invoke-DUNetworkScan, Export-DUDomainDoc, Invoke-DUMigration,
    Set-DUComputerCredential, Get-DUComputerCredential, Remove-DUComputerCredential, Add-DUTrustedHost, Get-DUWebUrl,
    Send-DUMessage, Get-DUWarrantyUrl, Get-DUSecurityStatus, Export-DUSecurityReport, Get-DUKnownDevice, Set-DUKnownDevice, Invoke-DUDocumentationRun, Register-DUDocSchedule, Unregister-DUDocSchedule, Update-DUOuiList,
    Get-DUGpo, Show-DUGpoReport, Edit-DUGpo, Backup-DUGpo, Get-DUGpoBackup, Restore-DUGpo, New-DUGpo, Set-DUGpoLink, Set-DUGpoStatus, Copy-DUGpo, Remove-DUGpo, Get-DUGpoBaseline, Get-DUGpoRegistryValue, Test-DUGpoBaseline, Set-DUGpoBaseline, Get-DUSecurityValue, Set-DUSecurityValue, Get-DUPasswordSaved, Test-DUAdmxStore, Install-DUAdmx, Get-DUTeamViewerId, Get-DUTeamViewerExe, Get-DUPasswordPolicy, Test-DUPasswordPolicy, Set-DUPasswordPolicy, Read-DUPasswordPolicyValues, New-DUPasswordPso, Set-DUPasswordPso, Get-DUDriveMap, New-DUDriveMap, Set-DUDriveMap, Remove-DUDriveMap, Get-DUMapGpoSuggestion, Get-DUShareInventory, Get-DUDriveSuggestion, Export-DUPolicyReport,
    Get-DUUser, Get-DUGroup, Get-DUOrganizationalUnit, New-DUUser, New-DUHomeFolder, Set-DUUser, New-DUGroup, Set-DUGroupMember, Copy-DUGroupMembership, New-DUUserShare, Get-DUFolderRedirection, New-DUFolderRedirection,
    Get-DUPrintServer, Get-DUPrinterInventory, Get-DUPrinter, Add-DUPrinter, Set-DUPrinter, Remove-DUPrinter, Install-DUPrinterDriver, Get-DUPrinterMap, New-DUPrinterMap, Set-DUPrinterMap, Remove-DUPrinterMap, Export-DUPrinterReport,
    Get-DUAdHealth, Get-DUAdHealthData, Invoke-DUAdHealthFix, Get-DUAdHealthFixPlan, Get-DUAdHealthScript, Export-DUAdHealthReport,
    Get-DUNetworkTopology, Export-DUNetworkMap, Test-DUPing,
    Get-DUNetDeviceHealth, Get-DUNetDeviceHealthFindings, Read-DUJsonArray, Repair-DUKnownDevice, Get-DUInactiveAccount, Get-DUInactiveFindings, Disable-DUInactiveAccount, Enable-DUInactiveAccount, Get-DUShareAccess, Get-DUShareFindings, Export-DUMonthlySecurityReport, Register-DUSecurityReportSchedule, Unregister-DUSecurityReportSchedule, Get-DUVulnOverview, Get-DUCertificateHealth, Get-DUCertificateFindings, Get-DUMonitorUrl, Set-DUMonitorUrl, Set-DUConfigValue, Get-DUBackupHealth, Get-DUBackupFindings, Export-DUMonitorReport, Get-DUMonitorSettings, Get-DUNetDeviceProbe, Get-DUNetDeviceSettings, Invoke-DURawHttp, Get-DUOobFirmware, Get-DUDriverInventory, Invoke-DUDellCommandUpdate, Export-DUNetDeviceHealthReport, Get-DUFirmwareFromText, Test-DUAdRecycleBin, Enable-DUAdRecycleBin, Get-DUUserRemovalCheck, Remove-DUUser, Get-DUDeletedUser, Restore-DUDeletedUser, Find-DUPrintServer, Get-DUPrinterHealth, Get-DUPrinterHealthData, Get-DUPrinterHealthFindings, Get-DUPrinterHealthSettings, Get-DUPrinterHealthFixPlan, Invoke-DUPrinterHealthFix, Restore-DUPrinterHealthFix, Export-DUPrinterHealthReport, Get-DUPrinterNameSuggestion, Get-DUPrinterVendor, Get-DUPrinterDeviceInfo, Test-DUTcpPort,
    Get-DUDeviceHealth, Get-DUDeviceHealthData, Get-DUDeviceHealthFindings, Get-DUDeviceHealthFixPlan, Invoke-DUDeviceHealthFix, Restore-DUDeviceHealthFix, Export-DUDeviceHealthReport, Test-DULapsSchema, Get-DULapsStatus, Get-DULapsPolicyValues, Initialize-DULaps, Get-DULapsPassword, Reset-DULapsPassword, New-DULocalAdmin, Invoke-DUGpoBaselineInteractive, Test-DUGpoValueInput,
    Test-DUClientReadiness, Get-DUClientReadinessFindings, Repair-DUClient, Enable-DUWorkerGpo, New-DUWorkerShare, Get-DUWinRMErrorHint,
    Get-DUApproval, Set-DUApproval, Remove-DUApproval, Get-DUApprovalRequest, Get-DUWindowsVersionStatus, Get-DUFeatureVersionSuggestion,
    Get-DUEdition, Test-DULocalBaseline, Set-DULocalBaseline, Restore-DULocalBaseline, Get-DULocalPasswordPolicy, Test-DULocalPasswordPolicy, Set-DULocalPasswordPolicy, Restore-DULocalPasswordPolicy, Get-DULocalAccount, New-DULocalAccount, Set-DULocalAccountEnabled, Set-DULocalAdminMembership, Reset-DULocalAccountPassword, Remove-DULocalAccount, Get-DULocalPrinter, Remove-DULocalPrinter, Clear-DULocalPrintQueue, Remove-DULocalUnusedPrinterDriver, Get-DUWindowsUpdateHealth, Repair-DUWindowsUpdate, Register-DULocalUpdateSchedule, Get-DULocalUpdateSchedule, Unregister-DULocalUpdateSchedule, Start-DULocalUpdateSchedule, Get-DUSelfUpdate, Install-DUSelfUpdate, Restore-DUSelfUpdate, Get-DUSelfUpdateBackup, Set-DUSelfUpdateSkip, Test-DUSelfUpdateDue, Get-DUSelfUpdateNotice,
    Get-DULogAnalysis, Get-DULogAnalysisFindings, Get-DULogAnalysisSettings, Get-DULogRule, Search-DUEventLog, Export-DULogAnalysisReport,
    Get-DUIntrusionCheck, Get-DUDhcpDnsCheck, Set-DUDhcpDnsAccount, Get-DUAdBackup, Set-DUAdBackup, Get-DUAdBackupCopy, Get-DUAdBackupItem, Restore-DUAdBackupItem, Restore-DUAdBackupInteractive
