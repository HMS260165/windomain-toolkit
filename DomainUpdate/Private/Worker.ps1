<#
    DomainUpdate - Worker
    Läuft LOKAL auf dem Client als SYSTEM (geplanter Task), weil die Windows-Update-API
    Download/Installation in einer WinRM-Remotesitzung verweigert (E_ACCESSDENIED) und
    winget im Systemkontext zuverlässiger arbeitet als in einer Remotesitzung.

    Push-Lauf : <WorkDir>\job.json  -> <WorkDir>\result.json   (Orchestrator liest das Ergebnis)
    Geplanter Lauf (-Scheduled, verteilt per Install-DUWorker oder GPO):
                <WorkDir>\job-scheduled.json -> <WorkDir>\result-scheduled.json
                + Kopie nach <ResultShare>\<Computer>.json, Neustart gemäß Job-Einstellung
    Log       : <WorkDir>\worker.log
#>
param(
    [Parameter(Mandatory)][string]$WorkDir,
    [switch]$Scheduled
)

# DU-WORKER-VERSION: 3.4.0
$WorkerVersion = '3.4.0'

$ErrorActionPreference = 'Stop'
$suffix     = if ($Scheduled) { '-scheduled' } else { '' }
$jobFile    = Join-Path $WorkDir "job$suffix.json"
$resultFile = Join-Path $WorkDir "result$suffix.json"
$logFile    = Join-Path $WorkDir 'worker.log'

# Log klein halten
if ((Test-Path $logFile) -and (Get-Item $logFile).Length -gt 5MB) { Move-Item $logFile "$logFile.old" -Force }

function Write-WLog {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Level, $Message
    Add-Content -Path $logFile -Value $line -Encoding UTF8
}

$statusFile = Join-Path $WorkDir "status$suffix.txt"
function Set-WStatus {
    # Aktueller Schritt für die Live-Anzeige im Orchestrator: "Prozent|Text"
    param([int]$Percent, [string]$Text)
    try { Set-Content -Path $statusFile -Value ("{0}|{1}" -f $Percent, $Text) -Encoding UTF8 } catch { }
}

function Test-PendingReboot {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($k in $keys) { if (Test-Path $k) { return $true } }
    try {
        $pfro = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop
        if ($pfro.PendingFileRenameOperations) { return $true }
    } catch { }
    return $false
}

# ---------------------------------------------------------------------------
# Software-Inventar (Basis für spätere CVE/KEV/EPSS-Priorisierung)
# ---------------------------------------------------------------------------
function Get-SoftwareInventory {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $items = foreach ($p in $paths) {
        Get-ItemProperty -Path $p -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } |
            ForEach-Object {
                [pscustomobject]@{
                    Name         = [string]$_.DisplayName
                    Version      = [string]$_.DisplayVersion
                    Publisher    = [string]$_.Publisher
                    InstallDate  = [string]$_.InstallDate
                    Architecture = if ($p -like '*WOW6432Node*') { 'x86' } else { 'x64' }
                }
            }
    }
    $items | Sort-Object Name, Version -Unique
}

# ---------------------------------------------------------------------------
# Windows Update über die COM-API (nutzt WSUS, wenn per GPO konfiguriert)
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Server-Cache (optional): Dateien vom Update-Server holen, sonst selbst aus dem Internet
# ---------------------------------------------------------------------------
$script:CacheShare = $null
function Get-WUpdateUrls($u) {
    $bundles = @(); foreach ($b in $u.BundledUpdates) { $bundles += $b }
    if (-not $bundles) { $bundles = @($u) }
    $urls = @()
    foreach ($b in $bundles) { try { foreach ($c in $b.DownloadContents) { if ($c.DownloadUrl) { $urls += [string]$c.DownloadUrl } } } catch { } }
    $urls
}
function Use-WCacheForUpdate($u) {
    # Legt die Update-Dateien aus der Server-Freigabe in den WU-Cache (CopyToCache). Rückgabe: $true wenn danach "heruntergeladen".
    if (-not $script:CacheShare) { return $false }
    try {
        $bundles = @(); foreach ($b in $u.BundledUpdates) { $bundles += $b }
        if (-not $bundles) { $bundles = @($u) }
        $local = Join-Path $WorkDir 'cache'
        New-Item -ItemType Directory -Path $local -Force | Out-Null
        foreach ($b in $bundles) {
            $urls = @(); foreach ($c in $b.DownloadContents) { if ($c.DownloadUrl) { $urls += [string]$c.DownloadUrl } }
            if (-not $urls) { return $false }
            $sc = New-Object -ComObject Microsoft.Update.StringColl
            foreach ($url in $urls) {
                $name = [IO.Path]::GetFileName(([uri]$url).AbsolutePath)
                $src = Join-Path $script:CacheShare "WU\$name"
                if (-not (Test-Path -LiteralPath $src)) { return $false }
                $dst = Join-Path $local $name
                Copy-Item -LiteralPath $src -Destination $dst -Force
                [void]$sc.Add($dst)
            }
            $b.CopyToCache($sc)
        }
        return [bool]$u.IsDownloaded
    }
    catch { Write-WLog "Cache: $($u.Title) nicht übernommen ($($_.Exception.Message)), lade selbst." 'WARN'; return $false }
    finally { Remove-Item (Join-Path $WorkDir 'cache\*') -Force -ErrorAction SilentlyContinue }
}
function Install-WWingetFromCache([string]$Id, [string]$Version) {
    # Installiert ein winget-Paket aus der Server-Freigabe (winget download). Rückgabe: Exitcode oder $null (= nicht im Cache / nicht möglich)
    if (-not $script:CacheShare -or -not $Version) { return $null }
    if ($Version -eq 'latest') {
        # Neuinstallation: neueste vom Server geladene Version nehmen
        $cand = @(Get-ChildItem -LiteralPath (Join-Path $script:CacheShare "Winget\$Id") -Directory -ErrorAction SilentlyContinue |
                  Sort-Object @{ e = { $v = $null; if ([version]::TryParse(($_.Name -replace '[^\d\.]', '').Trim('.'), [ref]$v)) { $v } else { [version]'0.0' } } }, LastWriteTime -Descending)
        if (-not $cand) { return $null }
        $Version = $cand[0].Name
    }
    $dir = Join-Path $script:CacheShare "Winget\$Id\$Version"
    if (-not (Test-Path -LiteralPath $dir)) { return $null }
    $yaml = Get-ChildItem -LiteralPath $dir -Filter *.yaml -ErrorAction SilentlyContinue | Select-Object -First 1
    $inst = Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -notin '.yaml', '.yml' } | Select-Object -First 1
    if (-not $yaml -or -not $inst) { return $null }
    $m = Get-Content -LiteralPath $yaml.FullName -Encoding UTF8
    $val = { param($k) $l = $m | Where-Object { $_ -match "^\s*-?\s*$($k):\s*(.+)$" } | Select-Object -First 1; if ($l -and $l -match ":\s*(.+)$") { $Matches[1].Trim().Trim("'").Trim('"') } }
    $type = [string](& $val 'InstallerType'); if (-not $type) { $type = [IO.Path]::GetExtension($inst.Name).TrimStart('.') }
    $sha = & $val 'InstallerSha256'; $silent = & $val 'Silent'; $custom = & $val 'Custom'
    if ((& $val 'NestedInstallerType') -or $type -in 'zip', 'portable', 'msstore', 'appx', 'msix') { return $null }
    $local = Join-Path $WorkDir 'cache'; New-Item -ItemType Directory -Path $local -Force | Out-Null
    $file = Join-Path $local $inst.Name
    Copy-Item -LiteralPath $inst.FullName -Destination $file -Force
    try {
        if ($sha -and (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $sha.ToUpper()) { Write-WLog "Cache: Prüfsumme von $($inst.Name) stimmt nicht, lade selbst." 'WARN'; return $null }
        $argLine = switch -Regex ($type) {
            '^(msi|wix)$' { "/i `"$file`" /qn /norestart $custom"; break }
            '^burn$'      { if ($silent) { "$silent $custom" } else { "/quiet /norestart $custom" }; break }
            '^nullsoft$'  { if ($silent) { "$silent $custom" } else { "/S $custom" }; break }
            '^inno$'      { if ($silent) { "$silent $custom" } else { "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- $custom" }; break }
            '^exe$'       { if ($silent) { "$silent $custom" } else { $null }; break }
            default       { $null }
        }
        if ($null -eq $argLine) { return $null }
        $exe = if ($type -in 'msi', 'wix') { 'msiexec.exe' } else { $file }
        Write-WLog "Cache: installiere $Id $Version aus $($inst.Name) ($type)"
        $p = Start-Process -FilePath $exe -ArgumentList $argLine.Trim() -Wait -PassThru -WindowStyle Hidden
        return $p.ExitCode
    }
    finally { Remove-Item $file -Force -ErrorAction SilentlyContinue }
}

function Invoke-WindowsUpdatePhase {
    param($Cfg, [bool]$ScanOnly, $Sel)

    $out = [ordered]@{
        Found = 0; Installed = 0; Failed = 0; RebootRequired = $false
        Updates = @(); Error = $null
    }
    try {
        $session  = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'DomainUpdate'
        $searcher = $session.CreateUpdateSearcher()

        switch ($Cfg.Source) {
            'MicrosoftUpdate' {
                $muId = '7971f918-a847-4430-9279-4a52d1efe18d'
                $sm = New-Object -ComObject Microsoft.Update.ServiceManager
                $registered = @($sm.Services | Where-Object { $_.ServiceID -eq $muId })
                if (-not $registered) { [void]$sm.AddService2($muId, 7, '') }
                $searcher.ServerSelection = 3   # ssOthers
                $searcher.ServiceID = $muId
            }
            'WindowsUpdate' { $searcher.ServerSelection = 2 }  # ssWindowsUpdate (WSUS umgehen)
            default         { $searcher.ServerSelection = 0 }  # ssDefault (WSUS falls konfiguriert)
        }

        Write-WLog "WU: Suche ($($Cfg.Source)) ..."
        $criteria = "IsInstalled=0 and IsHidden=0 and Type='Software'"
        if ($Cfg.IncludeDrivers) { $criteria = "IsInstalled=0 and IsHidden=0" }
        $search = $searcher.Search($criteria)

        $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
        $list = @()
        foreach ($u in $search.Updates) {
            $kbs  = @($u.KBArticleIDs | ForEach-Object { "KB$_" })
            $cats = @($u.Categories | ForEach-Object { $_.Name })
            $cves = @($u.CveIDs | ForEach-Object { $_ })

            $skipReason = $null
            if ($Cfg.ExcludeKB -and ($kbs | Where-Object { $Cfg.ExcludeKB -contains $_ })) { $skipReason = 'ExcludeKB' }
            elseif ($Cfg.ExcludeTitlePattern | Where-Object { $u.Title -like $_ }) { $skipReason = 'ExcludeTitlePattern' }
            elseif ($Cfg.IncludeCategories -and -not ($cats | Where-Object { $Cfg.IncludeCategories -contains $_ })) { $skipReason = 'Category' }
            elseif ($u.InstallationBehavior.CanRequestUserInput) { $skipReason = 'Interactive' }
            elseif ($Sel -and -not (@($Sel.WindowsUpdate) -contains $u.Title)) { $skipReason = 'NotSelected' }

            $entry = [ordered]@{
                Title       = $u.Title
                KB          = ($kbs -join ',')
                Categories  = ($cats -join ',')
                Severity    = [string]$u.MsrcSeverity
                CVEs        = ($cves -join ',')
                SizeMB      = [math]::Round($u.MaxDownloadSize / 1MB, 1)
                Files       = if ($skipReason) { @() } else { @(Get-WUpdateUrls $u) }
                Source      = ''
                Action      = if ($skipReason) { "Skipped:$skipReason" } elseif ($ScanOnly) { 'Available' } else { 'Pending' }
                Result      = ''
            }
            $list += $entry
            if (-not $skipReason) {
                if (-not $u.EulaAccepted) { $u.AcceptEula() }
                [void]$toInstall.Add($u)
            }
        }
        $out.Found = $toInstall.Count
        Write-WLog "WU: $($search.Updates.Count) gefunden, $($toInstall.Count) nach Filter."

        if (-not $ScanOnly -and $toInstall.Count -gt 0) {
            # Einzeln laden und installieren -> Fortschritt je Update sichtbar
            $codes = @{ 0 = 'NotStarted'; 1 = 'InProgress'; 2 = 'Succeeded'; 3 = 'SucceededWithErrors'; 4 = 'Failed'; 5 = 'Aborted' }
            $all = @(); foreach ($u in $toInstall) { $all += $u }
            $n = $all.Count
            for ($i = 0; $i -lt $n; $i++) {
                $u = $all[$i]
                $e = $list | Where-Object { $_.Title -eq $u.Title } | Select-Object -First 1
                $e.Action = 'Install'
                $one = New-Object -ComObject Microsoft.Update.UpdateColl
                [void]$one.Add($u)
                Set-WStatus ([int](($i / $n) * 100)) ("WU {0}/{1} Download: {2}" -f ($i + 1), $n, $u.Title)
                if (-not $u.IsDownloaded -and (Use-WCacheForUpdate $u)) { $e.Source = 'Server-Cache'; Write-WLog "WU: aus Server-Cache $($u.Title)" }
                if (-not $u.IsDownloaded) {
                    $mb = 0; try { $mb = [int]([double]$u.MaxDownloadSize / 1MB) } catch { }
                    try {
                        $base = (Get-ChildItem "$env:windir\SoftwareDistribution\Download" -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
                        Set-Content -Path (Join-Path $WorkDir 'dl.txt') -Value ("{0}|{1}" -f [double]$base, [double]$u.MaxDownloadSize) -Encoding ASCII
                    } catch { }
                    Set-WStatus ([int](($i / $n) * 100)) ("WU {0}/{1} Download{3}: {2}" -f ($i + 1), $n, $u.Title, $(if ($mb) { " (ca. $mb MB)" } else { '' }))
                    Write-WLog "WU: Download $($u.Title) (Internet)"
                    try { $dl = $session.CreateUpdateDownloader(); $dl.Updates = $one; [void]$dl.Download(); $e.Source = 'Internet' } catch { Write-WLog "WU: Download-Fehler $($_.Exception.Message)" 'WARN' }
                }
                if (-not $u.IsDownloaded) { $e.Result = 'DownloadFailed'; $out.Failed++; continue }

                Remove-Item (Join-Path $WorkDir 'dl.txt') -ErrorAction SilentlyContinue
                Set-WStatus ([int]((($i + 0.5) / $n) * 100)) ("WU {0}/{1} Installation: {2}" -f ($i + 1), $n, $u.Title)
                Write-WLog "WU: Installation $($u.Title)"
                try {
                    $inst = $session.CreateUpdateInstaller()
                    $inst.Updates = $one
                    $res = $inst.Install()
                    if ($res.RebootRequired) { $out.RebootRequired = $true }
                    $r = $res.GetUpdateResult(0)
                    $e.Result = $codes[[int]$r.ResultCode]
                    if ($r.HResult -ne 0) { $e.Result += (' (0x{0:X8})' -f $r.HResult) }
                    if ($r.ResultCode -in 2, 3) { $out.Installed++ } else { $out.Failed++ }
                }
                catch { $e.Result = "Failed ($($_.Exception.Message))"; $out.Failed++ }
                Write-WLog "WU: Ergebnis $($e.Result)"
            }
        }
        $out.Updates = $list
    }
    catch {
        $out.Error = $_.Exception.Message
        Write-WLog "WU-Fehler: $($out.Error)" 'ERROR'
    }
    $out
}

# ---------------------------------------------------------------------------
# winget (Third-Party)
# ---------------------------------------------------------------------------
function Get-WingetPath {
    $cmd = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    # Im SYSTEM-Kontext liegt winget nicht im PATH -> direkt im WindowsApps-Ordner suchen
    $cand = Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue |
        Sort-Object { [version]($_.Directory.Name -split '_')[1] } -Descending |
        Select-Object -First 1
    if ($cand) { return $cand.FullName }
    return $null
}

function ConvertFrom-WingetTable {
    # Parst die Tabelle von "winget upgrade" sprachunabhängig über die Spaltenpositionen
    # der Kopfzeile (Name | Id | Version | Verfügbar/Available | Quelle/Source).
    param([string[]]$Lines)
    $rows = @()
    $clean = $Lines | ForEach-Object { ($_ -split "`r")[-1] }
    $sep = -1
    for ($i = 0; $i -lt $clean.Count; $i++) { if ($clean[$i] -match '^-{10,}') { $sep = $i; break } }
    if ($sep -lt 1) { return $rows }
    $header = $clean[$sep - 1]
    $starts = @([regex]::Matches($header, '\S+') | ForEach-Object { $_.Index })
    if ($starts.Count -lt 4) { return $rows }

    for ($i = $sep + 1; $i -lt $clean.Count; $i++) {
        $l = $clean[$i]
        if ([string]::IsNullOrWhiteSpace($l) -or $l.Length -lt $starts[3]) { break }
        $get = {
            param($idx)
            $s = $starts[$idx]
            if ($s -ge $l.Length) { return '' }
            $e = if ($idx + 1 -lt $starts.Count) { [math]::Min($starts[$idx + 1], $l.Length) } else { $l.Length }
            $l.Substring($s, $e - $s).Trim()
        }
        $rows += [pscustomobject]@{
            Name      = & $get 0
            Id        = & $get 1
            Version   = & $get 2
            Available = & $get 3
            Source    = if ($starts.Count -ge 5) { & $get 4 } else { '' }
        }
    }
    $rows | Where-Object { $_.Id -and $_.Id -notmatch '\s' }
}

function Invoke-WingetPhase {
    param($Cfg, [bool]$ScanOnly, $Sel)
    $out = [ordered]@{ Available = $false; Found = 0; Upgraded = 0; Installed = 0; Failed = 0; Packages = @(); Error = $null }
    try {
        $winget = Get-WingetPath
        if (-not $winget) { $out.Error = 'winget nicht gefunden'; Write-WLog $out.Error 'WARN'; return $out }
        $out.Available = $true
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $common = @('--accept-source-agreements', '--disable-interactivity')

        Write-WLog "winget: $winget"
        & $winget source update @('--disable-interactivity') *> $null
        $raw = & $winget upgrade --source winget @common 2>&1 | ForEach-Object { "$_" }
        $pkgs = @(ConvertFrom-WingetTable -Lines $raw)

        $k = 0
        foreach ($p in $pkgs) {
            $k++
            $skip = $Cfg.ExcludeIds | Where-Object { $p.Id -like $_ }
            if ($Cfg.IncludeIds -and -not ($Cfg.IncludeIds | Where-Object { $p.Id -like $_ })) { $skip = 'NotIncluded' }
            if ($Sel -and -not (@($Sel.Winget) -contains $p.Id)) { $skip = 'NotSelected' }
            $entry = [ordered]@{
                Name = $p.Name; Id = $p.Id; Version = $p.Version; Available = $p.Available
                Action = if ($skip) { 'Skipped' } elseif ($ScanOnly) { 'Available' } else { 'Upgrade' }
                Result = ''; Source = ''
            }
            if (-not $skip) { $out.Found++ }
            if (-not $skip -and -not $ScanOnly) {
                Set-WStatus ([int](($k - 1) / [math]::Max(1, $pkgs.Count) * 100)) ("winget {0}/{1}: {2} {3} -> {4}" -f $k, $pkgs.Count, $p.Name, $p.Version, $p.Available)
                Write-WLog "winget: upgrade $($p.Id) $($p.Version) -> $($p.Available)"
                $code = Install-WWingetFromCache $p.Id $p.Available
                if ($null -ne $code -and $code -in 0, 1641, 3010) { $entry.Source = 'Server-Cache'; $code = 0 }
                else {
                    if ($null -ne $code) { Write-WLog "Cache-Installation $($p.Id) Exitcode $code, versuche winget direkt." 'WARN' }
                    $wgArgs = @('upgrade', '--id', $p.Id, '--exact', '--source', 'winget', '--silent',
                              '--accept-package-agreements') + $common
                    if ($Cfg.Force) { $wgArgs += '--force' }
                    $null = & $winget @wgArgs 2>&1
                    $code = $LASTEXITCODE; $entry.Source = 'Internet'
                }
                if ($code -eq 0) { $entry.Result = 'Succeeded'; $out.Upgraded++ }
                else { $entry.Result = ('Failed (0x{0:X8})' -f $code); $out.Failed++ }
            }
            $out.Packages += $entry
        }

        # Zusätzliche Pakete verteilen (Push-Installation), falls noch nicht vorhanden
        foreach ($id in @($Cfg.InstallIds)) {
            if (-not $id) { continue }
            if ($Sel -and -not (@($Sel.Winget) -contains $id)) { continue }
            $null = & $winget list --id $id --exact @common 2>&1
            if ($LASTEXITCODE -eq 0) { continue }   # bereits installiert -> Upgrade-Pfad oben
            $entry = [ordered]@{
                Name = $id; Id = $id; Version = ''; Available = 'latest'
                Action = if ($ScanOnly) { 'Missing' } else { 'Install' }; Result = ''; Source = ''
            }
            if (-not $ScanOnly) {
                Set-WStatus 90 "winget: installiere $id"
                Write-WLog "winget: install $id"
                $code = Install-WWingetFromCache $id 'latest'
                if ($null -ne $code -and $code -in 0, 1641, 3010) { $entry.Source = 'Server-Cache'; $code = 0 }
                else {
                    if ($null -ne $code) { Write-WLog "Cache-Installation $id Exitcode $code, versuche winget direkt." 'WARN' }
                    $wgArgs = @('install', '--id', $id, '--exact', '--source', 'winget', '--silent',
                              '--scope', 'machine', '--accept-package-agreements') + $common
                    $null = & $winget @wgArgs 2>&1
                    $code = $LASTEXITCODE
                    if ($code -ne 0) {
                        # nicht jedes Paket unterstützt --scope machine
                        $null = & $winget @($wgArgs | Where-Object { $_ -notin '--scope', 'machine' }) 2>&1
                        $code = $LASTEXITCODE
                    }
                    $entry.Source = 'Internet'
                }
                if ($code -eq 0) { $entry.Result = 'Succeeded'; $out.Installed++ }
                else { $entry.Result = ('Failed (0x{0:X8})' -f $code); $out.Failed++ }
            }
            $out.Packages += $entry
        }
        Write-WLog "winget: $($out.Found) Upgrades, $($out.Upgraded) ok, $($out.Installed) neu, $($out.Failed) Fehler."
    }
    catch {
        $out.Error = $_.Exception.Message
        Write-WLog "winget-Fehler: $($out.Error)" 'ERROR'
    }
    $out
}

# ---------------------------------------------------------------------------
# Chocolatey (optional)
# ---------------------------------------------------------------------------
function Invoke-ChocoPhase {
    param($Cfg, [bool]$ScanOnly, $Sel)
    $out = [ordered]@{ Available = $false; Found = 0; Upgraded = 0; Failed = 0; Packages = @(); Error = $null }
    try {
        $choco = Join-Path $env:ProgramData 'chocolatey\bin\choco.exe'
        if (-not (Test-Path $choco)) { $out.Error = 'Chocolatey nicht installiert'; return $out }
        $out.Available = $true
        $lines = & $choco outdated -r --ignore-pinned 2>$null
        foreach ($l in $lines) {
            $f = $l -split '\|'
            if ($f.Count -lt 3) { continue }
            $skip = $Cfg.ExcludeIds | Where-Object { $f[0] -like $_ }
            if ($Sel -and -not (@($Sel.Chocolatey) -contains $f[0])) { $skip = 'NotSelected' }
            $entry = [ordered]@{
                Name = $f[0]; Id = $f[0]; Version = $f[1]; Available = $f[2]
                Action = if ($skip) { 'Skipped' } elseif ($ScanOnly) { 'Available' } else { 'Upgrade' }
                Result = ''
            }
            if (-not $skip) { $out.Found++ }
            if (-not $skip -and -not $ScanOnly) {
                $null = & $choco upgrade $f[0] -y -r --no-progress 2>&1
                if ($LASTEXITCODE -in 0, 1641, 3010) { $entry.Result = 'Succeeded'; $out.Upgraded++ }
                else { $entry.Result = "Failed ($LASTEXITCODE)"; $out.Failed++ }
            }
            $out.Packages += $entry
        }
    }
    catch { $out.Error = $_.Exception.Message }
    $out
}

# ---------------------------------------------------------------------------
# Hauptablauf
# ---------------------------------------------------------------------------
$result = [ordered]@{
    ComputerName   = $env:COMPUTERNAME
    WorkerVersion  = $WorkerVersion
    RunType        = if ($Scheduled) { 'Scheduled' } else { 'Push' }
    RebootAction   = ''
    StartTime      = (Get-Date).ToString('s')
    EndTime        = $null
    OS             = $null
    OSBuild        = $null
    LoggedOnUser   = $null
    WindowsUpdate  = $null
    Winget         = $null
    Chocolatey     = $null
    Inventory      = @()
    RebootRequired = $false
    Nics           = @()
    FatalError     = $null
}

# Nur ein Lauf gleichzeitig (Push und geplanter Lauf teilen sich die WU-API)
$mutex = New-Object System.Threading.Mutex($false, 'Global\DomainUpdateWorker')
$haveLock = $false
$job = $null
try {
    try { $haveLock = $mutex.WaitOne([TimeSpan]::FromMinutes(2)) } catch [System.Threading.AbandonedMutexException] { $haveLock = $true }
    if (-not $haveLock) { throw 'Ein anderer DomainUpdate-Lauf ist auf diesem Computer aktiv.' }

    $job = Get-Content $jobFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $scanOnly = [bool]$job.ScanOnly
    Write-WLog "Start v$WorkerVersion ($($result.RunType), ScanOnly=$scanOnly)"

    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    $result.OS           = $os.Caption
    $result.OSBuild      = '{0}.{1}' -f $os.BuildNumber, (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
    $result.LoggedOnUser = $cs.UserName
    # Netzwerkkarten (MAC/IP) für Wake-on-LAN
    try {
        $result.Nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | Where-Object { $_.MACAddress -and $_.DefaultIPGateway } | ForEach-Object {
            $ip = @($_.IPAddress | Where-Object { $_ -match '^\d+\.' })[0]
            $mask = @($_.IPSubnet | Where-Object { $_ -match '^\d+\.' })[0]
            $prefix = if ($mask) { (([Net.IPAddress]$mask).GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2).Replace('0', '') } | Measure-Object -Property Length -Sum).Sum } else { 24 }
            [ordered]@{ Mac = $_.MACAddress; IP = $ip; Prefix = $prefix }
        })
    } catch { }

    Set-WStatus 0 'Software-Inventar …'
    if ($job.Inventory) { $result.Inventory = @(Get-SoftwareInventory) }
    # Auswahl aus der GUI: nur die für diesen Computer ausgewählten Updates/Pakete installieren
    $sel = $null
    if ($job.Selection) {
        $sel = $job.Selection.PSObject.Properties | Where-Object { $_.Name -eq $env:COMPUTERNAME } | ForEach-Object { $_.Value } | Select-Object -First 1
        if (-not $sel) { $sel = [pscustomobject]@{ WindowsUpdate = @(); Winget = @(); Chocolatey = @() } }
        Write-WLog "Auswahl aktiv: WU $(@($sel.WindowsUpdate).Count), winget $(@($sel.Winget).Count), choco $(@($sel.Chocolatey).Count)"
    }
    if ($job.WindowsUpdate.Enabled) { Set-WStatus 0 'Windows Update: Suche …' }
    if ($job.Cache -and $job.Cache.Share) {
        if (Test-Path -LiteralPath $job.Cache.Share) { $script:CacheShare = [string]$job.Cache.Share; Write-WLog "Server-Cache: $($script:CacheShare)" }
        else { Write-WLog "Server-Cache $($job.Cache.Share) nicht erreichbar, lade alles selbst." 'WARN' }
    }
    if ($job.WindowsUpdate.Enabled) { $result.WindowsUpdate = Invoke-WindowsUpdatePhase -Cfg $job.WindowsUpdate -ScanOnly $scanOnly -Sel $sel }
    if ($job.Winget.Enabled)        { Set-WStatus 0 'winget: Suche …' }
    if ($job.Winget.Enabled)        { $result.Winget        = Invoke-WingetPhase        -Cfg $job.Winget        -ScanOnly $scanOnly -Sel $sel }
    if ($job.Chocolatey.Enabled)    { $result.Chocolatey    = Invoke-ChocoPhase         -Cfg $job.Chocolatey    -ScanOnly $scanOnly -Sel $sel }

    # Inventar nach Third-Party-Updates erneut erfassen, damit es den Ist-Stand zeigt
    if ($job.Inventory -and -not $scanOnly -and (($result.Winget -and ($result.Winget.Upgraded -or $result.Winget.Installed)) -or ($result.Chocolatey -and $result.Chocolatey.Upgraded))) {
        $result.Inventory = @(Get-SoftwareInventory)
    }

    $result.RebootRequired = ($result.WindowsUpdate -and $result.WindowsUpdate.RebootRequired) -or (Test-PendingReboot)
}
catch {
    $result.FatalError = $_.Exception.Message
    Write-WLog "FATAL: $($result.FatalError)" 'ERROR'
}
finally {
    # Geplanter Lauf: Neustart selbst steuern (beim Push macht das der Orchestrator)
    if ($Scheduled -and $job -and $job.Reboot -and -not $result.FatalError -and -not $job.ScanOnly) {
        try {
            $mode = [string]$job.Reboot.Mode
            if ($mode -eq 'Force' -or ($mode -eq 'IfRequired' -and $result.RebootRequired)) {
                if ($result.OS -like '*Server*' -and -not $job.Reboot.Servers) {
                    $result.RebootAction = 'Skipped (Server: bitte manuell neu starten)'
                }
                elseif ($job.Reboot.SkipIfUserLoggedOn -and $result.LoggedOnUser) {
                    $result.RebootAction = "Skipped (User $($result.LoggedOnUser))"
                }
                elseif ($job.Reboot.At) {
                    # Zeitgesteuert (z. B. '22:00' = nächstes Vorkommen): einmalige SYSTEM-Aufgabe DomainUpdate-Reboot
                    $at = [string]$job.Reboot.At
                    $when = if ($at -match '^\d{1,2}:\d{2}$') { [datetime]::Today.Add([timespan]::Parse($at)) } else { [datetime]::Parse($at, [Globalization.CultureInfo]::GetCultureInfo('de-DE')) }
                    if ($when -le (Get-Date).AddMinutes(1)) { $when = $when.AddDays(1) }
                    $delay = [int]$job.Reboot.DelayMinutes
                    $msg = (([string]$job.Reboot.Message) -f $delay) -replace '"', "'"
                    $act = New-ScheduledTaskAction -Execute 'shutdown.exe' -Argument "/r /t $($delay * 60) /c `"$msg`" /d p:2:17"
                    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                    Register-ScheduledTask -TaskName 'DomainUpdate-Reboot' -Action $act -Trigger (New-ScheduledTaskTrigger -Once -At $when) -Principal $pri `
                        -Description "DomainUpdate: geplanter Neustart $($when.ToString('dd.MM.yyyy HH:mm'))" -Force | Out-Null
                    @{ At = $when.ToString('s'); WarnMinutes = $delay; OnlyIfRequired = $false } | ConvertTo-Json | Set-Content (Join-Path $WorkDir 'reboot.json') -Encoding UTF8
                    $result.RebootAction = "Geplant $($when.ToString('dd.MM.yyyy HH:mm'))"
                }
                else {
                    $delay = [int]$job.Reboot.DelayMinutes
                    $msg = ([string]$job.Reboot.Message) -f $delay
                    & shutdown.exe /r /t ($delay * 60) /c $msg /d p:2:17 | Out-Null
                    $result.RebootAction = if ($LASTEXITCODE -eq 0) { "Scheduled (+$delay min)" } else { "Failed ($LASTEXITCODE)" }
                }
            }
            elseif ($mode -ne 'None') { $result.RebootAction = 'NotNeeded' }
        }
        catch { $result.RebootAction = "Failed: $($_.Exception.Message)" }
        Write-WLog "Neustart: $($result.RebootAction)"
    }

    $result.EndTime = (Get-Date).ToString('s')
    Set-WStatus 100 'fertig'
    $json = $result | ConvertTo-Json -Depth 6
    $tmp = "$resultFile.tmp"
    $json | Set-Content -Path $tmp -Encoding UTF8
    Move-Item -Path $tmp -Destination $resultFile -Force

    # Ergebnis zentral ablegen (Computerkonto braucht Schreibrecht auf der Freigabe)
    if ($Scheduled -and $job -and $job.ResultShare) {
        try {
            $target = Join-Path $job.ResultShare "$($env:COMPUTERNAME).json"
            $json | Set-Content -Path "$target.tmp" -Encoding UTF8
            Move-Item -Path "$target.tmp" -Destination $target -Force
            Write-WLog "Ergebnis nach $target kopiert."
        }
        catch { Write-WLog "Ergebnis konnte nicht auf die Freigabe kopiert werden: $($_.Exception.Message)" 'WARN' }
    }
    if ($haveLock) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
    Write-WLog 'Ende'
}
