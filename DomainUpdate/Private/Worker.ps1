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

# DU-WORKER-VERSION: 3.7.1
$WorkerVersion = '3.7.1'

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

# ---------------------------------------------------------------------------
# Freigaben (ab Worker 3.6.0): Windows-Funktionsupdates und große Versionssprünge bei winget
# $script:Approvals kommt aus dem Job: @{ Type = 'FeatureUpdate'|'Winget'; Id; Version; Status = 'Approved'|'Deferred'|'Blocked'; From = 'yyyy-MM-dd'; Computers = @() }
# ---------------------------------------------------------------------------
$script:Approvals = @()

function ConvertTo-WFeatureNumber([string]$V) {
    # '26H2' -> 2602, '25H1' -> 2501 (zum Vergleichen)
    if ($V -match '^(\d{2})H(\d)$') { [int]$Matches[1] * 100 + [int]$Matches[2] } else { 0 }
}

function Test-WApproval {
    # Liefert @{ State = 'Approved'|'Deferred'|'Blocked'|'None'; Until = 'yyyy-MM-dd' }
    param([string]$Type, [string]$Id, [string]$Version, [datetime]$Now = (Get-Date))
    $today = $Now.Date
    $hits = @($script:Approvals | Where-Object {
            $_ -and [string]$_.Type -eq $Type -and $Id -like [string]$_.Id -and
            (-not [string]$_.Version -or [string]$_.Version -eq '*' -or [string]$_.Version -eq $Version) -and
            (-not @($_.Computers | Where-Object { $_ }) -or @($_.Computers) -contains $env:COMPUTERNAME) })
    if (-not $hits) { return @{ State = 'None'; Until = '' } }
    if (@($hits | Where-Object { $_.Status -eq 'Blocked' })) { return @{ State = 'Blocked'; Until = '' } }
    $wait = @()
    foreach ($h in $hits) {
        $from = $null; if ([string]$h.From) { try { $from = [datetime]::ParseExact([string]$h.From, 'yyyy-MM-dd', $null) } catch { } }
        if ($h.Status -in 'Approved', 'Deferred' -and (-not $from -or $from -le $today)) {
            if ($h.Status -eq 'Approved' -or $from) { return @{ State = 'Approved'; Until = '' } }
        }
        if ($from) { $wait += $from }
    }
    $u = @($wait | Sort-Object)[0]
    @{ State = 'Deferred'; Until = $(if ($u) { $u.ToString('yyyy-MM-dd') } else { '' }) }
}

function Get-WFeatureInfo {
    # Aktuelle Windows-Version des Clients (Arbeitsstationen)
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $build = 0; try { $build = [int]$cv.CurrentBuildNumber } catch { }
    $pt = 1; try { $pt = [int](Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).ProductType } catch { }
    [ordered]@{
        Product   = if ($build -ge 22000) { 'Windows 11' } else { 'Windows 10' }
        Current   = [string]$cv.DisplayVersion
        Build     = $build
        IsClient  = ($pt -eq 1)
    }
}

function Set-WFeatureTarget {
    # Setzt die Microsoft-Richtlinie "Zielversion für Funktionsupdates" (TargetReleaseVersion):
    # ohne Freigabe = aktuelle Version halten, mit Freigabe = freigegebene (höchste) Version.
    # Rückgabe: Text für Log/Ergebnis
    param($Cfg, [bool]$ScanOnly)
    $fi = Get-WFeatureInfo
    $script:FeatureInfo = $fi
    if (-not $fi.IsClient) { return 'Server: keine Funktionsupdates über Windows Update' }
    if (-not $fi.Current) { return 'aktuelle Windows-Version unbekannt' }
    $prod = $fi.Product; $target = $fi.Current
    $cands = @($script:Approvals | Where-Object { $_ -and $_.Type -eq 'FeatureUpdate' -and [string]$_.Version -match '^\d{2}H\d$' } |
        ForEach-Object { [pscustomobject]@{ Id = [string]$_.Id; Version = ([string]$_.Version).ToUpper() } } | Sort-Object Id, Version -Unique)
    $best = $null
    foreach ($c in $cands) {
        $p = if ($c.Id -like 'Windows 1*' -and $c.Id -notmatch '\*') { $c.Id } else { $prod }
        if ($p -eq 'Windows 10' -and $prod -eq 'Windows 11') { continue }          # kein Rückschritt auf Windows 10
        $st = Test-WApproval 'FeatureUpdate' $p $c.Version
        if ($st.State -ne 'Approved') { continue }
        $n = (ConvertTo-WFeatureNumber $c.Version) + $(if ($p -eq 'Windows 11') { 100000 } else { 0 })
        $curN = (ConvertTo-WFeatureNumber $fi.Current) + $(if ($prod -eq 'Windows 11') { 100000 } else { 0 })
        if ($n -le $curN) { continue }                                              # nie zurück
        if (-not $best -or $n -gt $best.N) { $best = @{ N = $n; Product = $p; Version = $c.Version } }
    }
    if ($best) { $prod = $best.Product; $target = $best.Version }
    $script:FeatureTarget = "$prod $target"
    if (-not $Cfg -or $Cfg.Manage -eq $false) { return "Zielversion wird nicht verwaltet (FeatureUpdates.Manage = `$false), freigegeben: $prod $target" }
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $old = Get-ItemProperty $key -ErrorAction SilentlyContinue
    $mark = Join-Path $WorkDir 'feature-target.txt'
    $last = if (Test-Path $mark) { (Get-Content $mark -Raw -ErrorAction SilentlyContinue).Trim() } else { '' }
    $oldText = if ($old -and $old.TargetReleaseVersion -eq 1) { "$($old.ProductVersion) $($old.TargetReleaseVersionInfo)" } else { '' }
    if ($oldText -and $last -and $oldText -ne $last -and $oldText -ne "$prod $target") {
        Write-WLog "Zielversion war '$oldText' (nicht von DomainUpdate gesetzt, evtl. Gruppenrichtlinie). Eine GPO setzt ihren Wert beim nächsten gpupdate wieder." 'WARN'
    }
    if ($oldText -eq "$prod $target") { Set-Content -Path $mark -Value "$prod $target" -Encoding ASCII; return "Zielversion $prod $target (unverändert)" }
    try {
        if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
        New-ItemProperty -Path $key -Name 'TargetReleaseVersion' -Value 1 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $key -Name 'ProductVersion' -Value $prod -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $key -Name 'TargetReleaseVersionInfo' -Value $target -PropertyType String -Force | Out-Null
        Set-Content -Path $mark -Value "$prod $target" -Encoding ASCII
        Write-WLog "Zielversion gesetzt: $prod $target (vorher: $(if ($oldText) { $oldText } else { 'keine' }))"
        "Zielversion $prod $target gesetzt"
    }
    catch { Write-WLog "Zielversion konnte nicht gesetzt werden: $($_.Exception.Message)" 'WARN'; "Zielversion nicht gesetzt: $($_.Exception.Message)" }
}

function Get-WMajor([string]$V) {
    if ($V -match '^\s*[<>]') { return $null }   # winget zeigt '< 1.2' bei unbekannter Version
    if ($V -match '^\D{0,2}(\d+)') { [int64]$Matches[1] } else { $null }
}

# ---------------------------------------------------------------------------
# Windows Update asynchron laden/installieren -> echter Fortschritt (Prozent, Bytes)
# Die WU-API ruft für Fortschritt/Ende ein Automationsobjekt mit DISPID 0 auf (siehe
# IUpdateDownloader::BeginDownload). Klappt das nicht, fällt der Worker auf den
# bisherigen synchronen Aufruf zurück.
# ---------------------------------------------------------------------------
function Get-WAsyncCallback {
    if ($null -ne $script:WAsyncCb) { return $script:WAsyncCb }
    $script:WAsyncCb = $false
    try {
        if (-not ('DUWorker.WuCallback' -as [type])) {
            Add-Type -Language CSharp -TypeDefinition @'
using System.Runtime.InteropServices;
namespace DUWorker {
    [ComVisible(true)]
    [ClassInterface(ClassInterfaceType.AutoDispatch)]
    public class WuCallback {
        [DispId(0)]
        public void Invoke(object job, object args) { }
    }
}
'@ -ErrorAction Stop
        }
        $script:WAsyncCb = New-Object DUWorker.WuCallback
    }
    catch { Write-WLog "WU: Fortschrittsanzeige nicht verfügbar ($($_.Exception.Message)), lade/installiere ohne Prozentangabe." 'WARN' }
    $script:WAsyncCb
}

function Write-WDlProgress([double]$Pct, [double]$Got, [double]$Total) {
    # dl.txt: "job|Prozent|geladene Bytes|Gesamtbytes" (liest der Heartbeat im Orchestrator)
    try { Set-Content -Path (Join-Path $WorkDir 'dl.txt') -Value ("job|{0}|{1}|{2}" -f [int]$Pct, $Got, $Total) -Encoding ASCII } catch { }
}

function Invoke-WUpdateDownload {
    # Lädt EIN Update (Sammlung mit 1 Eintrag). Gibt $true zurück, wenn die asynchrone Variante lief.
    param($Session, $One, [int]$Index, [int]$Count, [string]$Title)
    $dl = $Session.CreateUpdateDownloader(); $dl.Updates = $One
    $cb = Get-WAsyncCallback
    $job = $null
    if ($cb) {
        try { $job = $dl.BeginDownload($cb, $cb, $null) }
        catch { Write-WLog "WU: asynchroner Download nicht möglich ($($_.Exception.Message)), lade synchron." 'WARN'; $script:WAsyncCb = $false; $job = $null }
    }
    if (-not $job) {
        # Rückfall: synchron, Fortschritt nur als geladene MB (Gesamtgröße der WU-API ist bei kumulativen Updates viel zu hoch)
        try {
            $base = (Get-ChildItem "$env:windir\SoftwareDistribution\Download" -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
            Set-Content -Path (Join-Path $WorkDir 'dl.txt') -Value ("{0}|0" -f [double]$base) -Encoding ASCII
        } catch { }
        [void]$dl.Download()
        return $false
    }
    $lastTxt = ''
    try {
        while (-not $job.IsCompleted) {
            Start-Sleep -Seconds 3
            try {
                $p = $job.GetProgress()
                $pct = [int]$p.PercentComplete
                $got = [double]$p.TotalBytesDownloaded; $tot = [double]$p.TotalBytesToDownload
                $mbTxt = if ($tot -gt 0) { ' ({0:0}/{1:0} MB)' -f [math]::Floor($got / 1MB), [math]::Ceiling($tot / 1MB) } else { '' }
                $txt = "WU {0}/{1} Download {3} %{4}: {2}" -f ($Index + 1), $Count, $Title, $pct, $mbTxt
                if ($txt -ne $lastTxt) {
                    # nur bei Änderung schreiben: steht der Download wirklich, greift der Hänger-Hinweis
                    Write-WDlProgress $pct $got $tot
                    Set-WStatus ([int]((($Index + $pct / 200) / $Count) * 100)) $txt
                    $lastTxt = $txt
                }
            } catch { }
        }
        [void]$dl.EndDownload($job)
    }
    finally { try { $job.CleanUp() } catch { } }
    $true
}

function Invoke-WUpdateInstall {
    # Installiert EIN Update; Fortschritt der Installation in Prozent im Status. Gibt das Installationsergebnis zurück.
    param($Installer, [int]$Index, [int]$Count, [string]$Title)
    $cb = Get-WAsyncCallback
    $job = $null
    if ($cb) {
        try { $job = $Installer.BeginInstall($cb, $cb, $null) }
        catch {
            $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }   # COM-Fehlercode steckt in der inneren Ausnahme
            $hr = '0x{0:X8}' -f $ex.HResult
            if ($hr -in '0x80240009', '0x80240016') { throw }   # andere Installation aktiv -> Aufrufer wartet und versucht erneut
            Write-WLog "WU: asynchrone Installation nicht möglich ($($_.Exception.Message)), installiere synchron." 'WARN'; $script:WAsyncCb = $false; $job = $null
        }
    }
    if (-not $job) { return $Installer.Install() }
    $lastPct = -1
    try {
        while (-not $job.IsCompleted) {
            Start-Sleep -Seconds 3
            try {
                $p = $job.GetProgress()
                $pct = [int]$p.CurrentUpdatePercentComplete
                if ($pct -ne $lastPct) {
                    Set-WStatus ([int]((($Index + 0.5 + $pct / 200) / $Count) * 100)) ("WU {0}/{1} Installation {3} %: {2}" -f ($Index + 1), $Count, $Title, $pct)
                    $lastPct = $pct
                }
            } catch { }
        }
        return $Installer.EndInstall($job)
    }
    finally { try { $job.CleanUp() } catch { } }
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

            $skipReason = $null; $note = ''
            # Funktionsupdate (z. B. "Feature update to Windows 11, version 26H2" / "Funktionsupdate für Windows 11, Version 26H2")
            $isFeature = ($u.Title -match '(?i)feature update|funktionsupdate') -or ($cats -contains 'Upgrades')
            if ($isFeature) {
                $fv = if ($u.Title -match '(?i)\b(\d{2}H\d)\b') { $Matches[1].ToUpper() } else { '' }
                $fp = if ($u.Title -match 'Windows 1[01]') { $Matches[0] } elseif ($script:FeatureInfo) { $script:FeatureInfo.Product } else { 'Windows 11' }
                $st = Test-WApproval 'FeatureUpdate' $fp $fv
                $picked = $Sel -and (@($Sel.WindowsUpdate) -contains $u.Title)
                if ($Cfg.ExcludeKB -and ($kbs | Where-Object { $Cfg.ExcludeKB -contains $_ })) { $skipReason = 'ExcludeKB' }
                elseif ($st.State -eq 'Blocked') { $skipReason = 'FeatureBlocked'; $note = "Gesperrt: $fp $fv" }
                elseif ($st.State -eq 'Approved' -or $picked) { $note = if ($picked -and $st.State -ne 'Approved') { "einmalig ausgewählt: $fp $fv" } else { "genehmigt: $fp $fv" } }
                elseif ($st.State -eq 'Deferred') { $skipReason = 'FeatureDeferred'; $note = "Zurückgestellt$(if ($st.Until) { " bis $($st.Until)" }): $fp $fv" }
                else { $skipReason = 'FeatureNotApproved'; $note = "Freigabe nötig: $fp $fv" }
                if ($note) { Write-WLog "WU: Funktionsupdate $($u.Title) -> $note" }
            }
            elseif ($Cfg.ExcludeKB -and ($kbs | Where-Object { $Cfg.ExcludeKB -contains $_ })) { $skipReason = 'ExcludeKB' }
            elseif ($Cfg.ExcludeTitlePattern | Where-Object { $u.Title -like $_ }) { $skipReason = 'ExcludeTitlePattern' }
            elseif ($Cfg.IncludeCategories -and -not ($Cfg.IncludeDrivers -and [int]$u.Type -eq 2) -and -not ($cats | Where-Object { $Cfg.IncludeCategories -contains $_ })) { $skipReason = 'Category' }   # Treiber (Type 2) mit IncludeDrivers nicht an den Kategorien scheitern lassen
            elseif ($u.InstallationBehavior.CanRequestUserInput) { $skipReason = 'Interactive' }
            elseif ($Sel -and -not (@($Sel.WindowsUpdate) -contains $u.Title)) { $skipReason = 'NotSelected' }
            if ($isFeature -and -not $skipReason -and $Sel -and -not (@($Sel.WindowsUpdate) -contains $u.Title)) { $skipReason = 'NotSelected' }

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
                Result      = if ($skipReason -like 'Feature*') { $note } else { '' }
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
                    # MaxDownloadSize ist bei kumulativen Updates (Express/UUP) die Summe ALLER Varianten (z. B. 90 GB) -> nicht anzeigen.
                    # Die echte Größe liefert der Download-Job (TotalBytesToDownload).
                    Set-WStatus ([int](($i / $n) * 100)) ("WU {0}/{1} Download: {2}" -f ($i + 1), $n, $u.Title)
                    Write-WLog "WU: Download $($u.Title) (Internet)"
                    try { [void](Invoke-WUpdateDownload -Session $session -One $one -Index $i -Count $n -Title $u.Title); $e.Source = 'Internet' } catch { Write-WLog "WU: Download-Fehler $($_.Exception.Message)" 'WARN' }
                }
                if (-not $u.IsDownloaded) { $e.Result = 'DownloadFailed'; $out.Failed++; continue }

                Remove-Item (Join-Path $WorkDir 'dl.txt') -ErrorAction SilentlyContinue
                Set-WStatus ([int]((($i + 0.5) / $n) * 100)) ("WU {0}/{1} Installation: {2}" -f ($i + 1), $n, $u.Title)
                Write-WLog "WU: Installation $($u.Title)"
                try {
                    $inst = $session.CreateUpdateInstaller()
                    $inst.Updates = $one
                    # Läuft gerade eine andere Installation (Windows Update im Hintergrund, Defender, MSI)? Dann warten statt scheitern.
                    $retries = 0
                    while ($true) {
                        $waited = 0
                        while ($inst.IsBusy -and $waited -lt 900) {
                            if ($waited -eq 0) { Write-WLog 'WU: eine andere Installation läuft, warte (max. 15 min) ...' 'WARN' }
                            Set-WStatus ([int]((($i + 0.5) / $n) * 100)) ("WU {0}/{1} wartet auf andere Installation: {2}" -f ($i + 1), $n, $u.Title)
                            Start-Sleep -Seconds 30; $waited += 30
                        }
                        try { $res = Invoke-WUpdateInstall -Installer $inst -Index $i -Count $n -Title $u.Title }
                        catch {
                            $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
                            $hx = '0x{0:X8}' -f $ex.HResult
                            if ($hx -in '0x80240009', '0x80240016' -and $retries -lt 3) { $retries++; Write-WLog "WU: $hx (andere Installation aktiv), Versuch $retries von 3 in 60 s erneut." 'WARN'; Start-Sleep -Seconds 60; continue }
                            throw
                        }
                        $r = $res.GetUpdateResult(0)
                        $hr = '0x{0:X8}' -f $r.HResult
                        # 0x80240009 = WU_E_OPERATIONINPROGRESS, 0x80240016 = WU_E_INSTALL_NOT_ALLOWED (andere Installation aktiv)
                        if ($r.ResultCode -notin 2, 3 -and $hr -in '0x80240009', '0x80240016' -and $retries -lt 3) {
                            $retries++
                            Write-WLog "WU: $hr (andere Installation aktiv), Versuch $retries von 3 in 60 s erneut." 'WARN'
                            Start-Sleep -Seconds 60; continue
                        }
                        break
                    }
                    if ($res.RebootRequired) { $out.RebootRequired = $true }
                    $e.Result = $codes[[int]$r.ResultCode]
                    if ($r.HResult -ne 0) {
                        $why = switch ($hr) {
                            '0x80240009' { ' andere Installation lief, später erneut' }
                            '0x80240016' { ' andere Installation lief oder Neustart ausstehend' }
                            '0x80070070' { ' zu wenig Speicherplatz' }
                            '0x800F081F' { ' Komponentenspeicher beschädigt (DISM /RestoreHealth)' }
                            '0x80073712' { ' Komponentenspeicher beschädigt (DISM /RestoreHealth)' }
                            '0x800736B3' { ' Komponentenspeicher: benötigte Baugruppe fehlt (DISM /RestoreHealth; hilft das nicht: Einstellungen > System > Wiederherstellung > Probleme mit Windows Update beheben > Jetzt neu installieren)' }
                            '0x800F0922' { ' Installation abgebrochen (Systemreservierte Partition voll, VPN oder .NET-Komponenten; CBS.log prüfen)' }
                            '0x80240017' { ' Update gilt nicht für dieses System' }
                            default      { '' }
                        }
                        $e.Result += " ($hr$why)"
                    }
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
# winget-Rückgabecodes (Quelle: github.com/microsoft/winget-cli doc/windows/package-manager/winget/returnCodes.md)
# Klasse: Ok | OkReboot | OkNoChange | Retry | Reset (Quellen zurücksetzen, dann wiederholen) | Scope (ohne --scope machine wiederholen) | Fail
$script:WingetCodes = @{
    0x8A15002B = @('OkNoChange', 'kein anwendbares Update (bereits aktuell)')
    0x8A150061 = @('OkNoChange', 'bereits installiert')
    0x8A15010D = @('OkNoChange', 'eine andere Version ist bereits installiert')
    0x8A15010E = @('OkNoChange', 'eine neuere Version ist bereits installiert')
    0x8A15004F = @('OkNoChange', 'verfügbare Version ist nicht neuer als die installierte')
    0x8A150109 = @('OkReboot',   'Neustart nötig, um die Installation abzuschließen')
    0x8A15010B = @('OkReboot',   'Installer startet den PC zum Abschließen neu')
    0x8A150102 = @('Retry',      'eine andere Installation läuft gerade')
    0x8A150008 = @('Retry',      'Download des Installers fehlgeschlagen')
    0x8A15002E = @('Retry',      'Download unvollständig (Größe stimmt nicht)')
    0x8A15006B = @('Retry',      'Download der Abhängigkeiten fehlgeschlagen')
    0x8A15006D = @('Retry',      'benötigter Dienst ist beschäftigt oder nicht verfügbar')
    0x8A150107 = @('Retry',      'keine Internetverbindung')
    0x8A150040 = @('Retry',      'Lesefehler beim Download')
    0x8A150045 = @('Reset',      'winget-Quelle lässt sich nicht öffnen')
    0x8A15004B = @('Reset',      'eine oder mehrere winget-Quellen lassen sich nicht öffnen')
    0x8A15000F = @('Reset',      'Daten der winget-Quelle fehlen')
    0x8A15000A = @('Reset',      'Index der winget-Quelle ist beschädigt')
    0x8A15000B = @('Reset',      'Konfiguration der winget-Quellen ist beschädigt')
    0x8A15003F = @('Reset',      'Daten der winget-Quelle beschädigt')
    0x8A15005C = @('Tar',        'Archiv ließ sich nicht entpacken (Windows-Shell-Entpacker scheitert als SYSTEM)')
    0x8A150010 = @('Scope',      'kein passender Installer für dieses System/diesen Bereich')
    0x8A150059 = @('Scope',      'Argument wird vom Paket nicht unterstützt')
    0x8A150112 = @('Scope',      'ungültiger Parameter für den Installer')
    0x8A150101 = @('Fail',       'Programm läuft gerade beim Benutzer: schließen lassen und erneut versuchen')
    0x8A150103 = @('Fail',       'Dateien sind in Benutzung: Programm schließen lassen und erneut versuchen')
    0x8A150111 = @('Fail',       'Programm wird von einer anderen Anwendung verwendet')
    0x8A15010A = @('Fail',       'vor der Installation ist ein Neustart nötig')
    0x8A150105 = @('Fail',       'Datenträger voll')
    0x8A150106 = @('Fail',       'zu wenig Arbeitsspeicher')
    0x8A150104 = @('Fail',       'Abhängigkeit fehlt auf diesem System')
    0x8A150110 = @('Fail',       'Abhängigkeiten konnten nicht installiert werden')
    0x8A150014 = @('Fail',       'Paket nicht gefunden (winget-Id prüfen)')
    0x8A150016 = @('Fail',       'mehrere Pakete passen (exakte winget-Id angeben)')
    0x8A150011 = @('Fail',       'Prüfsumme des Installers passt nicht (Paket beim Hersteller geändert, später erneut versuchen)')
    0x8A15010F = @('Fail',       'durch Richtlinie der Organisation blockiert')
    0x8A15003A = @('Fail',       'durch Gruppenrichtlinie blockiert (winget-Richtlinien prüfen)')
    0x8A150056 = @('Fail',       'Installer verweigert die Ausführung als Administrator/SYSTEM (nur benutzerweise installierbar)')
    0x8A150068 = @('Fail',       'Paket ist angeheftet (winget pin), Upgrade gesperrt')
    0x8A150050 = @('Fail',       'installierte Version unbekannt, Upgrade nur mit "Erzwingen"')
    0x8A150019 = @('Fail',       'winget verlangt Administratorrechte')
    0x8A150041 = @('Fail',       'Paketvereinbarung nicht angenommen')
    0x8A150046 = @('Fail',       'Quellvereinbarung nicht angenommen')
    0x8A150049 = @('Fail',       'MSI-Installation fehlgeschlagen')
    0x8A150115 = @('Fail',       'Installer meldet einen eigenen Fehler')
    0x8A150108 = @('Fail',       'Installer-Fehler, Hersteller kontaktieren')
    0x8A150113 = @('Fail',       'Paket wird von diesem System nicht unterstützt')
    0x8A150114 = @('Fail',       'Installer unterstützt kein Upgrade der vorhandenen Version')
    0x8A15010C = @('Fail',       'Installation abgebrochen')
}

function ConvertTo-WU32([int64]$N) { if ($N -lt 0) { $N + 4294967296 } else { $N } }   # Exitcodes als vorzeichenlose Zahl vergleichen
function Get-WingetCodeInfo([int64]$Code) {
    $key = ConvertTo-WU32 $Code
    $hex = '0x{0:X8}' -f $key
    if ($Code -eq 0)          { return [pscustomobject]@{ Class = 'Ok'; Text = 'erfolgreich'; Hex = $hex } }
    if ($Code -in 3010, 1641) { return [pscustomobject]@{ Class = 'OkReboot'; Text = 'Neustart nötig'; Hex = $hex } }
    if ($Code -eq 1618)       { return [pscustomobject]@{ Class = 'Retry'; Text = 'eine andere MSI-Installation läuft gerade'; Hex = $hex } }
    if ($Code -eq -1)         { return [pscustomobject]@{ Class = 'Fail'; Text = 'Zeitüberschreitung: Installer hängt (wartet vermutlich auf eine Eingabe) und wurde beendet'; Hex = 'Timeout' } }
    if ($Code -eq -2)         { return [pscustomobject]@{ Class = 'Fail'; Text = 'winget konnte nicht gestartet werden'; Hex = 'Start' } }
    if ($key -eq 3221225781)  { return [pscustomobject]@{ Class = 'Fail'; Text = 'winget startet im SYSTEM-Kontext nicht (Laufzeitbibliothek fehlt, App-Installer aktualisieren)'; Hex = $hex } }   # 0xC0000135
    foreach ($k in $script:WingetCodes.Keys) {
        if ((ConvertTo-WU32 $k) -eq $key) { $v = $script:WingetCodes[$k]; return [pscustomobject]@{ Class = $v[0]; Text = $v[1]; Hex = $hex } }
    }
    [pscustomobject]@{ Class = 'Fail'; Text = 'Fehler'; Hex = $hex }
}

function Test-WingetExe([string]$Path) {
    # Startet winget.exe testweise; im SYSTEM-Kontext kann eine ältere/kaputte Version mit 0xC0000135 abbrechen
    # Erst die ganze Ausgabe holen, dann auswerten: "| Select-Object -First 1" direkt am Aufruf beendet winget nach der ersten Zeile, und Windows
    # PowerShell meldet dann meist den Code -1, obwohl winget in Ordnung ist. Unter 'Stop' würde außerdem schon eine Zeile auf stderr abbrechen.
    $ErrorActionPreference = 'Continue'
    $script:WingetTest = ''
    try {
        $all = @(& $Path --version 2>&1 | ForEach-Object { "$_".Trim() })
        $code = $LASTEXITCODE
        $v = @($all | Where-Object { $_ -match '^v?\d+\.\d+' })[0]
        if ($code -eq 0 -and $v) { return $v }
        $script:WingetTest = "Code $(if ($null -eq $code) { '?' } else { '0x{0:X8}' -f $code }) $(@($all | Where-Object { $_ }) -join ' ')".Trim()
    } catch { $script:WingetTest = $_.Exception.Message }
    $null
}

function Get-WingetPath {
    $cand = @()
    $cmd = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -notlike '*\Microsoft\WindowsApps\winget.exe') { $cand += $cmd.Source }
    # Im SYSTEM-Kontext liegt winget nicht im PATH -> direkt im WindowsApps-Ordner suchen (neueste zuerst)
    $cand += @(Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue |
        Sort-Object { $v = $null; if ([version]::TryParse(($_.Directory.Name -split '_')[1], [ref]$v)) { $v } else { [version]'0.0' } } -Descending |
        ForEach-Object FullName)
    if ($cmd) { $cand += $cmd.Source }
    $script:WingetVersion = ''
    foreach ($p in @($cand | Select-Object -Unique)) {
        $ver = Test-WingetExe $p
        if ($ver) { $script:WingetVersion = $ver; return $p }
        Write-WLog "winget unter $p startet nicht ($($script:WingetTest)), versuche nächste Version." 'WARN'
    }
    if ($cand) { $script:WingetMissingReason = 'winget vorhanden, startet aber im SYSTEM-Kontext nicht (App-Installer über Microsoft Store oder Repair-WinGetPackageManager -AllUsers aktualisieren). ' + $script:WingetTest }
    else { $script:WingetMissingReason = 'winget nicht gefunden: App-Installer ist für diesen PC nicht bereitgestellt (Microsoft Store > App-Installer aktualisieren)' }
    return $null
}

function Invoke-WWinget {
    # Ruft winget mit Zeitlimit auf, fängt die Ausgabe für das Log ab. Code -1 = Zeitüberschreitung (Prozessbaum beendet)
    param([string[]]$Arguments, [int]$TimeoutMinutes = 30)
    $tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $so = Join-Path $WorkDir "winget-$tag.out"; $se = Join-Path $WorkDir "winget-$tag.err"
    $argLine = ($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $code = $null; $timedOut = $false
    try {
        $p = Start-Process -FilePath $script:Winget -ArgumentList $argLine -NoNewWindow -PassThru -RedirectStandardOutput $so -RedirectStandardError $se
        $null = $p.Handle   # sonst ist ExitCode nach dem Ende ggf. leer
        if (-not $p.WaitForExit([int][math]::Max(1, $TimeoutMinutes) * 60000)) {
            $timedOut = $true
            & taskkill.exe /PID $p.Id /T /F 2>&1 | Out-Null
            $code = -1
        }
        else { $p.WaitForExit(); $code = $p.ExitCode }
    }
    catch { $code = -2; Set-Content -Path $se -Value $_.Exception.Message -Encoding UTF8 -ErrorAction SilentlyContinue }
    $lines = @()
    foreach ($f in $so, $se) {
        if (Test-Path $f) {
            $lines += @(Get-Content -LiteralPath $f -Encoding UTF8 -ErrorAction SilentlyContinue | ForEach-Object { ($_ -split "`r")[-1].Trim() } |
                Where-Object { $_ -and $_ -notmatch '^[-\\|/]$' -and $_ -notmatch '[▀-▟]' })
            Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
        }
    }
    if ($null -eq $code) { $code = -2 }
    [pscustomobject]@{ Code = [int64]$code; Lines = $lines; TimedOut = $timedOut }
}

function Reset-WWingetSource {
    Write-WLog 'winget: setze Quellen zurück (source reset --force) und lade sie neu.' 'WARN'
    & $script:Winget source reset --force --disable-interactivity *> $null
    & $script:Winget source update --disable-interactivity *> $null
}

function Set-WWingetTarExtraction {
    # Bekanntes winget-Problem: ZIP-Pakete (z. B. TeamViewer Host) lassen sich als SYSTEM mit dem Windows-Shell-Entpacker
    # nicht entpacken ("Failed to extract the contents of the archive", 0x8A15005C). Abhilfe laut winget-Doku:
    # installBehavior.archiveExtractionMethod = "tar" (tar.exe ist in Windows enthalten). Gilt nur für das SYSTEM-Profil.
    if ($script:WingetTarDone) { return }
    $script:WingetTarDone = $true
    if (-not (Test-Path "$env:windir\System32\tar.exe")) { Write-WLog 'winget: tar.exe fehlt, Entpack-Methode bleibt Standard.' 'WARN'; return }
    $files = @()
    try {
        $exp = (& $script:Winget settings export 2>$null | Out-String)
        if ($exp -match '\{') { $j = $exp.Substring($exp.IndexOf('{')) | ConvertFrom-Json; if ($j.userSettingsFile) { $files += [string]$j.userSettingsFile } }
    } catch { }
    if (-not $files) {
        $files = @("$env:LOCALAPPDATA\Microsoft\WinGet\Settings\defaultState\settings.json",
                   "$env:LOCALAPPDATA\Microsoft\WinGet\Settings\settings.json",
                   "$env:LOCALAPPDATA\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\settings.json")
    }
    foreach ($f in $files) {
        try {
            $obj = $null
            if (Test-Path -LiteralPath $f) {
                $txt = (Get-Content -LiteralPath $f -Raw -Encoding UTF8) -replace '(?m)^\s*//.*$', ''
                try { $obj = $txt | ConvertFrom-Json } catch { Copy-Item -LiteralPath $f -Destination "$f.bak" -Force; $obj = $null }
            }
            if (-not $obj) { $obj = [pscustomobject]@{ '$schema' = 'https://aka.ms/winget-settings.schema.json' } }
            if (-not $obj.PSObject.Properties['installBehavior']) { $obj | Add-Member -NotePropertyName installBehavior -NotePropertyValue ([pscustomobject]@{}) }
            if ([string]$obj.installBehavior.archiveExtractionMethod -eq 'tar') { continue }
            $obj.installBehavior | Add-Member -NotePropertyName archiveExtractionMethod -NotePropertyValue 'tar' -Force
            New-Item -ItemType Directory -Path (Split-Path $f) -Force | Out-Null
            [IO.File]::WriteAllText($f, ($obj | ConvertTo-Json -Depth 10), (New-Object Text.UTF8Encoding($false)))
            Write-WLog "winget: Entpacken per tar.exe eingestellt ($f)."
        }
        catch { Write-WLog "winget: Einstellung $f nicht geschrieben: $($_.Exception.Message)" 'WARN' }
    }
}

function Invoke-WWingetAction {
    # Installation/Upgrade mit Wiederholung bei vorübergehenden Fehlern und klarer Fehlermeldung
    param([string[]]$WgArgs, [string]$Id, $Cfg)
    $max = if ($null -ne $Cfg.Retries) { [int]$Cfg.Retries } else { 2 }
    $tmo = if ($Cfg.TimeoutMinutes) { [int]$Cfg.TimeoutMinutes } else { 30 }
    $didReset = $false; $didTar = $false
    $try = 0
    while ($true) {
        $try++
        $r = Invoke-WWinget -Arguments $WgArgs -TimeoutMinutes $tmo
        $info = Get-WingetCodeInfo $r.Code
        if ($info.Class -eq 'Tar' -and -not $didTar) {
            # einmalig auf tar.exe umstellen (falls die vorbeugende Einstellung nicht gegriffen hat) und sofort erneut
            $didTar = $true; $script:WingetTarDone = $false; Set-WWingetTarExtraction
            Write-WLog "winget: $Id Archiv nicht entpackbar, neuer Versuch mit tar.exe." 'WARN'
            continue
        }
        if ($info.Class -notin 'Retry', 'Reset' -or $try -gt $max) { break }
        if ($info.Class -eq 'Reset' -and -not $didReset) { Reset-WWingetSource; $didReset = $true }
        $wait = if ($r.Code -eq 1618 -or $info.Hex -eq '0x8A150102') { 60 * $try } else { 20 * $try }
        Write-WLog "winget: $Id Versuch $try fehlgeschlagen ($($info.Hex) $($info.Text)), neuer Versuch in $wait s." 'WARN'
        Set-WStatus 50 "winget: $Id wartet $wait s ($($info.Text))"
        Start-Sleep -Seconds $wait
    }
    if ($info.Class -notlike 'Ok*') {
        $tail = @($r.Lines | Select-Object -Last 12)
        if ($tail) { Write-WLog "winget-Ausgabe ($Id): $($tail -join ' | ')" 'WARN' }
    }
    [pscustomobject]@{ Code = $r.Code; Info = $info; Tries = $try; Lines = $r.Lines }
}

function Format-WingetResult($A) {
    switch ($A.Info.Class) {
        'Ok'         { 'Succeeded' }
        'OkReboot'   { 'Succeeded (Neustart nötig)' }
        'OkNoChange' { "Succeeded ($($A.Info.Text))" }
        default      { "Failed ($($A.Info.Hex) $($A.Info.Text)$(if ($A.Tries -gt 1) { ", $($A.Tries) Versuche" }))" }
    }
}

function Test-WingetInstalled([string]$Id, [string[]]$Common) {
    $null = & $script:Winget list --id $Id --exact @Common 2>&1
    $LASTEXITCODE -eq 0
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
    $out = [ordered]@{ Available = $false; Version = ''; Found = 0; Upgraded = 0; Installed = 0; Failed = 0; RebootRequired = $false; Packages = @(); Error = $null }
    try {
        $script:Winget = Get-WingetPath
        $winget = $script:Winget
        if (-not $winget) { $out.Error = $script:WingetMissingReason; Write-WLog $out.Error 'WARN'; return $out }
        $out.Available = $true; $out.Version = $script:WingetVersion
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $common = @('--accept-source-agreements', '--disable-interactivity')

        Write-WLog "winget: $winget ($($script:WingetVersion))"
        if (-not $ScanOnly) { Set-WWingetTarExtraction }
        & $winget source update @('--disable-interactivity') *> $null
        if ($LASTEXITCODE -ne 0) {
            Write-WLog ("winget: Quellen-Update meldet {0}" -f (Get-WingetCodeInfo $LASTEXITCODE).Hex) 'WARN'
            Reset-WWingetSource
        }
        $raw = @(& $winget upgrade --source winget @common 2>&1 | ForEach-Object { "$_" })
        $listCode = $LASTEXITCODE
        $pkgs = @(ConvertFrom-WingetTable -Lines $raw)
        if (-not $pkgs -and $listCode -ne 0 -and (Get-WingetCodeInfo $listCode).Class -in 'Reset', 'Retry') {
            # Quelle defekt/nicht erreichbar: einmal zurücksetzen und erneut suchen (statt still "0 Updates" zu melden)
            Reset-WWingetSource
            $raw = @(& $winget upgrade --source winget @common 2>&1 | ForEach-Object { "$_" })
            $listCode = $LASTEXITCODE
            $pkgs = @(ConvertFrom-WingetTable -Lines $raw)
        }
        if (-not $pkgs -and $listCode -ne 0 -and (Get-WingetCodeInfo $listCode).Class -ne 'OkNoChange' -and (ConvertTo-WU32 $listCode) -ne (ConvertTo-WU32 0x8A150014)) {
            $ci = Get-WingetCodeInfo $listCode
            $out.Error = "winget-Suche fehlgeschlagen ($($ci.Hex) $($ci.Text))"
            Write-WLog "$($out.Error): $((@($raw | Where-Object { $_.Trim() }) | Select-Object -Last 6) -join ' | ')" 'ERROR'
        }

        $k = 0
        foreach ($p in $pkgs) {
            $k++
            $skip = $Cfg.ExcludeIds | Where-Object { $p.Id -like $_ }
            if ($Cfg.IncludeIds -and -not ($Cfg.IncludeIds | Where-Object { $p.Id -like $_ })) { $skip = 'NotIncluded' }
            if ($Sel -and -not (@($Sel.Winget) -contains $p.Id)) { $skip = 'NotSelected' }
            # Großer Versionssprung (neue Hauptversion) nur mit Freigabe
            $note = ''
            if (-not $skip -and $Cfg.MajorUpgradeApproval) {
                $m1 = Get-WMajor $p.Version; $m2 = Get-WMajor $p.Available
                if ($null -ne $m1 -and $null -ne $m2 -and $m2 -gt $m1 -and -not ($Cfg.MajorUpgradeExemptIds | Where-Object { $_ -and $p.Id -like $_ })) {
                    $st = Test-WApproval 'Winget' $p.Id "$m2"
                    $picked = $Sel -and (@($Sel.Winget) -contains $p.Id)
                    if ($st.State -eq 'Blocked') { $skip = 'MajorBlocked'; $note = "Gesperrt: Hauptversion $m1 -> $m2" }
                    elseif ($st.State -eq 'Approved' -or $picked) { Write-WLog "winget: $($p.Id) Hauptversion $m1 -> $m2 $(if ($st.State -eq 'Approved') { 'genehmigt' } else { 'einmalig ausgewählt' })" }
                    elseif ($st.State -eq 'Deferred') { $skip = 'MajorDeferred'; $note = "Zurückgestellt$(if ($st.Until) { " bis $($st.Until)" }): Hauptversion $m1 -> $m2" }
                    else { $skip = 'MajorNotApproved'; $note = "Freigabe nötig: Hauptversion $m1 -> $m2" }
                    if ($note) { Write-WLog "winget: $($p.Id) $($p.Version) -> $($p.Available): $note" }
                }
            }
            $entry = [ordered]@{
                Name = $p.Name; Id = $p.Id; Version = $p.Version; Available = $p.Available
                Action = if ($skip) { 'Skipped' } elseif ($ScanOnly) { 'Available' } else { 'Upgrade' }
                Result = $note; Source = ''
            }
            if (-not $skip) { $out.Found++ }
            if (-not $skip -and -not $ScanOnly) {
                Set-WStatus ([int](($k - 1) / [math]::Max(1, $pkgs.Count) * 100)) ("winget {0}/{1}: {2} {3} -> {4}" -f $k, $pkgs.Count, $p.Name, $p.Version, $p.Available)
                Write-WLog "winget: upgrade $($p.Id) $($p.Version) -> $($p.Available)"
                $code = Install-WWingetFromCache $p.Id $p.Available
                if ($null -ne $code -and $code -in 0, 1641, 3010) {
                    $entry.Source = 'Server-Cache'
                    $a = [pscustomobject]@{ Code = $code; Info = (Get-WingetCodeInfo $code); Tries = 1 }
                }
                else {
                    if ($null -ne $code) { Write-WLog "Cache-Installation $($p.Id) Exitcode $code, versuche winget direkt." 'WARN' }
                    $wgArgs = @('upgrade', '--id', $p.Id, '--exact', '--source', 'winget', '--silent',
                              '--accept-package-agreements') + $common
                    if ($Cfg.Force) { $wgArgs += '--force' }
                    $a = Invoke-WWingetAction -WgArgs $wgArgs -Id $p.Id -Cfg $Cfg
                    $entry.Source = 'Internet'
                }
                $entry.Result = Format-WingetResult $a
                if ($a.Info.Class -eq 'OkReboot') { $out.RebootRequired = $true }
                if ($a.Info.Class -like 'Ok*') { $out.Upgraded++ } else { $out.Failed++ }
                Write-WLog "winget: $($p.Id) -> $($entry.Result)" $(if ($a.Info.Class -like 'Ok*') { 'INFO' } else { 'ERROR' })
            }
            $out.Packages += $entry
        }

        # Zusätzliche Pakete verteilen (Push-Installation), falls noch nicht vorhanden
        foreach ($id in @($Cfg.InstallIds)) {
            if (-not $id) { continue }
            if ($Sel -and -not (@($Sel.Winget) -contains $id)) { continue }
            if (@($out.Packages | Where-Object { $_.Id -eq $id -and $_.Action -ne 'Skipped' })) { continue }   # schon über den Upgrade-Pfad bearbeitet
            if (Test-WingetInstalled $id $common) {
                # bereits installiert und aktuell: sichtbar melden statt still zu übergehen
                $out.Packages += [ordered]@{ Name = $id; Id = $id; Version = ''; Available = ''
                    Action = if ($ScanOnly) { 'Present' } else { 'Install' }; Result = if ($ScanOnly) { '' } else { 'Succeeded (bereits installiert und aktuell)' }; Source = '' }
                Write-WLog "winget: $id ist bereits installiert und aktuell."
                continue
            }
            $entry = [ordered]@{
                Name = $id; Id = $id; Version = ''; Available = 'latest'
                Action = if ($ScanOnly) { 'Missing' } else { 'Install' }; Result = ''; Source = ''
            }
            if (-not $ScanOnly) {
                Set-WStatus 90 "winget: installiere $id"
                Write-WLog "winget: install $id"
                $code = Install-WWingetFromCache $id 'latest'
                if ($null -ne $code -and $code -in 0, 1641, 3010) {
                    $entry.Source = 'Server-Cache'
                    $a = [pscustomobject]@{ Code = $code; Info = (Get-WingetCodeInfo $code); Tries = 1 }
                }
                else {
                    if ($null -ne $code) { Write-WLog "Cache-Installation $id Exitcode $code, versuche winget direkt." 'WARN' }
                    $wgArgs = @('install', '--id', $id, '--exact', '--source', 'winget', '--silent',
                              '--scope', 'machine', '--accept-package-agreements') + $common
                    $a = Invoke-WWingetAction -WgArgs $wgArgs -Id $id -Cfg $Cfg
                    if ($a.Info.Class -eq 'Scope') {
                        # nicht jedes Paket unterstützt --scope machine
                        Write-WLog "winget: $id ohne --scope machine erneut ($($a.Info.Text))." 'WARN'
                        $a = Invoke-WWingetAction -WgArgs @($wgArgs | Where-Object { $_ -notin '--scope', 'machine' }) -Id $id -Cfg $Cfg
                    }
                    $entry.Source = 'Internet'
                }
                if ($a.Info.Class -notlike 'Ok*' -and (Test-WingetInstalled $id $common)) {
                    # Installer meldet Fehler, Paket ist aber da (häufig bei EXE-Installern mit eigenem Rückgabecode)
                    Write-WLog "winget: $id meldet $($a.Info.Hex), ist laut 'winget list' aber installiert." 'WARN'
                    $a = [pscustomobject]@{ Code = 0; Info = [pscustomobject]@{ Class = 'OkNoChange'; Text = "installiert, Installer meldete $($a.Info.Hex)"; Hex = $a.Info.Hex }; Tries = $a.Tries }
                }
                $entry.Result = Format-WingetResult $a
                if ($a.Info.Class -eq 'OkReboot') { $out.RebootRequired = $true }
                if ($a.Info.Class -like 'Ok*') { $out.Installed++ } else { $out.Failed++ }
                Write-WLog "winget: $id -> $($entry.Result)" $(if ($a.Info.Class -like 'Ok*') { 'INFO' } else { 'ERROR' })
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
    WindowsVersion = $null
    FeatureTarget  = $null
    WindowsUpdate  = $null
    Winget         = $null
    Chocolatey     = $null
    Inventory      = @()
    RebootRequired = $false
    Nics           = @()
    FatalError     = $null
}

# Nur ein Lauf gleichzeitig (Push und geplanter Lauf teilen sich die WU-API)
function Write-WPowerGuard {
    # Schutzskript (vom Server im Job mitgeliefert) als Reboot.ps1 ablegen; liefert den Pfad
    $gs = Join-Path $WorkDir 'Reboot.ps1'
    [IO.File]::WriteAllText($gs, [string]$job.PowerGuard, (New-Object Text.UTF8Encoding($true)))
    $gs
}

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
    # Freigaben und Zielversion für Funktionsupdates
    $script:Approvals = @($job.Approvals | Where-Object { $_ })
    try {
        $ft = Set-WFeatureTarget -Cfg $job.FeatureUpdates -ScanOnly $scanOnly
        $result.WindowsVersion = if ($script:FeatureInfo) { "$($script:FeatureInfo.Product) $($script:FeatureInfo.Current)".Trim() } else { '' }
        $result.FeatureTarget = [string]$script:FeatureTarget
        Write-WLog "Windows-Version: $($result.WindowsVersion) | $ft"
    } catch { Write-WLog "Zielversion: $($_.Exception.Message)" 'WARN' }
    if ($job.WindowsUpdate.Enabled) { $result.WindowsUpdate = Invoke-WindowsUpdatePhase -Cfg $job.WindowsUpdate -ScanOnly $scanOnly -Sel $sel }
    if ($job.Winget.Enabled)        { Set-WStatus 0 'winget: Suche …' }
    if ($job.Winget.Enabled)        { $result.Winget        = Invoke-WingetPhase        -Cfg $job.Winget        -ScanOnly $scanOnly -Sel $sel }
    if ($job.Chocolatey.Enabled)    { $result.Chocolatey    = Invoke-ChocoPhase         -Cfg $job.Chocolatey    -ScanOnly $scanOnly -Sel $sel }

    # Inventar nach Third-Party-Updates erneut erfassen, damit es den Ist-Stand zeigt
    if ($job.Inventory -and -not $scanOnly -and (($result.Winget -and ($result.Winget.Upgraded -or $result.Winget.Installed)) -or ($result.Chocolatey -and $result.Chocolatey.Upgraded))) {
        $result.Inventory = @(Get-SoftwareInventory)
    }

    $result.RebootRequired = ($result.WindowsUpdate -and $result.WindowsUpdate.RebootRequired) -or ($result.Winget -and $result.Winget.RebootRequired) -or (Test-PendingReboot)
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
                    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                    if ($job.PowerGuard) {
                        # Schutzskript: wartet zur geplanten Zeit, falls noch eine Installation läuft
                        $gs = Write-WPowerGuard
                        @{ At = $when.ToString('s'); WarnMinutes = $delay; Message = [string]$job.Reboot.Message; OnlyIfRequired = $false; Action = 'Restart'
                           MaxWaitMinutes = $(if ($job.PowerWait) { [int]$job.PowerWait } else { 60 }); Source = 'geplant nach Updates' } | ConvertTo-Json | Set-Content (Join-Path $WorkDir 'reboot.json') -Encoding UTF8
                        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$gs`" -ConfigFile reboot.json"
                        $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 6)
                        Register-ScheduledTask -TaskName 'DomainUpdate-Reboot' -Action $act -Trigger (New-ScheduledTaskTrigger -Once -At $when) -Principal $pri -Settings $set `
                            -Description "DomainUpdate: geplanter Neustart $($when.ToString('dd.MM.yyyy HH:mm'))" -Force | Out-Null
                    }
                    else {
                        $act = New-ScheduledTaskAction -Execute 'shutdown.exe' -Argument "/r /t $($delay * 60) /c `"$msg`" /d p:2:17"
                        Register-ScheduledTask -TaskName 'DomainUpdate-Reboot' -Action $act -Trigger (New-ScheduledTaskTrigger -Once -At $when) -Principal $pri `
                            -Description "DomainUpdate: geplanter Neustart $($when.ToString('dd.MM.yyyy HH:mm'))" -Force | Out-Null
                        @{ At = $when.ToString('s'); WarnMinutes = $delay; OnlyIfRequired = $false } | ConvertTo-Json | Set-Content (Join-Path $WorkDir 'reboot.json') -Encoding UTF8
                    }
                    $result.RebootAction = "Geplant $($when.ToString('dd.MM.yyyy HH:mm'))"
                }
                else {
                    $delay = [int]$job.Reboot.DelayMinutes
                    $msg = ([string]$job.Reboot.Message) -f $delay
                    if ($job.PowerGuard) {
                        # Schutzskript als eigene SYSTEM-Aufgabe: startet erst, wenn dieser Lauf (Mutex) und
                        # jede andere Installation beendet ist, und überwacht die Vorwarnzeit
                        $gs = Write-WPowerGuard
                        @{ Action = 'Restart'; WarnMinutes = $delay; Message = [string]$job.Reboot.Message; OnlyIfRequired = $false
                           MaxWaitMinutes = $(if ($job.PowerWait) { [int]$job.PowerWait } else { 60 }); Source = 'nach Updates'; Reason = 'p:2:17' } |
                            ConvertTo-Json | Set-Content (Join-Path $WorkDir 'power-now.json') -Encoding UTF8
                        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$gs`" -ConfigFile power-now.json"
                        $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                        $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 6) -MultipleInstances IgnoreNew
                        Register-ScheduledTask -TaskName 'DomainUpdate-PowerNow' -Action $act -Principal $pri -Settings $set -Force `
                            -Description 'DomainUpdate: Neustart nach Updates - wartet auf laufende Installationen' | Out-Null
                        Start-ScheduledTask -TaskName 'DomainUpdate-PowerNow'
                        $result.RebootAction = "Scheduled (+$delay min nach Ende aller Installationen)"
                    }
                    else {
                        & shutdown.exe /r /t ($delay * 60) /c $msg /d p:2:17 | Out-Null
                        $result.RebootAction = if ($LASTEXITCODE -eq 0) { "Scheduled (+$delay min)" } else { "Failed ($LASTEXITCODE)" }
                    }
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
