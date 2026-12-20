# =============================================================================
# Selbstaktualisierung aus GitHub (ab v5.6.0 / Lokal 1.3.0)
#   Get-DUSelfUpdate          neue Version auf GitHub suchen (ändert nichts)
#   Install-DUSelfUpdate      nach Genehmigung installieren (Vorschau mit -WhatIf)
#   Restore-DUSelfUpdate      letzte Aktualisierung rückgängig machen
#   Set-DUSelfUpdateSkip      eine Version überspringen (keine Nachfrage mehr)
#   Test-DUSelfUpdateDue      ist eine automatische Abfrage fällig? (Oberfläche beim Start)
# Regeln: nur Releases des eigenen Repositorys, ZIP muss zur .sha512-Datei des Releases passen,
# Modul-GUID und Edition müssen übereinstimmen. Konfiguration, Freigaben, Sperrliste, Zugangsdaten,
# Sicherungen, Cache und Berichte werden nie überschrieben oder gelöscht. Vor dem Tausch werden alle
# geänderten Programmdateien gesichert (Config\Backup\Programm_<Zeit>_v<alt>).
# =============================================================================

$script:DUSelfUpdateProtect = '^(DomainUpdate[\\/]Config[\\/](?!DomainUpdate\.config\.default\.psd1$)|(DomainUpdate[\\/])?(Cache|Reports|Logs?|Backup)[\\/])|\.(log|bak)$'

function Get-DUSelfUpdateContext {
    param([hashtable]$Config)
    $man = Import-PowerShellDataFile (Join-Path $script:ModuleRoot 'DomainUpdate.psd1')
    $repo = if ($Config -and $Config.SelfUpdate -and $Config.SelfUpdate.Repository) { [string]$Config.SelfUpdate.Repository } else { '' }
    if (-not $repo) {
        $uri = [string]$man.PrivateData.PSData.ProjectUri
        if (-not $uri) { $uri = 'https://github.com/HMS260165/windomain-toolkit' }
        $m = [regex]::Match($uri, 'github\.com/([^/\s]+/[^/\s#?]+)')
        $repo = if ($m.Success) { $m.Groups[1].Value -replace '\.git$', '' } else { '' }
    }
    if ($repo -notmatch '^[\w.-]+/[\w.-]+$') { throw "Kein gültiges GitHub-Repository für die Aktualisierung: '$repo' (SelfUpdate.Repository, Format Besitzer/Name)." }
    $ed = Get-DUEdition
    [pscustomobject]@{
        Repository = $repo
        Product    = $ed.Name
        IsLokal    = [bool]$ed.IsLokal
        Installed  = [string]$ed.Version
        Guid       = [string]$man.GUID
        Root       = Split-Path $script:ModuleRoot -Parent
        StateFile  = Join-Path $script:ModuleRoot 'Config\SelfUpdate.json'
        BackupDir  = Join-Path $script:ModuleRoot 'Config\Backup'
        LogFile    = Join-Path $script:ModuleRoot 'Config\Backup\selbstupdate.log'
    }
}

function Get-DUSelfUpdateState {
    param($Ctx)
    $s = $null
    if (Test-Path -LiteralPath $Ctx.StateFile) { try { $s = Get-Content -LiteralPath $Ctx.StateFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { } }
    $h = @{ LastCheck = ''; Latest = ''; Skip = ''; LastInstall = $null; Notice = $null }
    if ($s) { foreach ($p in $s.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    $h
}
function Save-DUSelfUpdateState {
    param($Ctx, [hashtable]$State)
    try {
        [System.IO.Directory]::CreateDirectory((Split-Path $Ctx.StateFile)) | Out-Null
        [System.IO.File]::WriteAllText($Ctx.StateFile, ([pscustomobject]$State | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($true)))
    } catch { Write-DULog "Selbstaktualisierung: Zustand nicht gespeichert ($($_.Exception.Message))" 'WARN' }
}
function Write-DUSelfUpdateLog {
    param($Ctx, [string]$Text, [string]$Level = 'INFO')
    try { [System.IO.Directory]::CreateDirectory((Split-Path $Ctx.LogFile)) | Out-Null; [System.IO.File]::AppendAllText($Ctx.LogFile, ('{0:yyyy-MM-dd HH:mm:ss} [{1,-5}] {2}' -f (Get-Date), $Level, $Text) + "`r`n", (New-Object System.Text.UTF8Encoding($false))) } catch { }
    try { Write-DULog "Selbstaktualisierung | $Text" $Level } catch { }
}
function Get-DUSelfUpdateWebParams {
    param([hashtable]$Config)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $p = @{ UseBasicParsing = $true; TimeoutSec = 60; ErrorAction = 'Stop'; UserAgent = 'WinDomain-Toolkit-SelfUpdate' }
    $proxy = ''
    if ($Config -and $Config.SelfUpdate -and $Config.SelfUpdate.Proxy) { $proxy = [string]$Config.SelfUpdate.Proxy }
    elseif ($Config -and $Config.Vulnerability -and $Config.Vulnerability.Proxy) { $proxy = [string]$Config.Vulnerability.Proxy }
    if ($proxy) { $p.Proxy = $proxy; $p.ProxyUseDefaultCredentials = $true }
    $p
}
function ConvertTo-DUSelfUpdateVersion([string]$Tag) {
    $m = [regex]::Match([string]$Tag, '^[vV]?(\d+)\.(\d+)\.(\d+)$')
    if ($m.Success) { New-Object version ([int]$m.Groups[1].Value), ([int]$m.Groups[2].Value), ([int]$m.Groups[3].Value) } else { $null }
}
function Get-DUSha512File([string]$Path) {
    # bewusst .NET statt Get-FileHash (liefert unter -WhatIf in Windows PowerShell 5.1 nichts)
    $sha = [System.Security.Cryptography.SHA512]::Create(); $fs = [System.IO.File]::OpenRead($Path)
    try { (($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $fs.Dispose(); $sha.Dispose() }
}

function Get-DUSelfUpdate {
    <#
    .SYNOPSIS  Sucht auf GitHub nach einer neueren Version dieses Tools (WinDomain Toolkit bzw. Lokal-Update-Tool). Ändert nichts.
    .DESCRIPTION
        Fragt die Releases des eigenen Repositorys ab (api.github.com, ohne Anmeldung), ignoriert Entwürfe und
        (ohne SelfUpdate.IncludePrerelease) Vorabversionen und vergleicht mit der installierten Version.
        Liefert u. a. UpdateAvailable, Latest, Notes (Release-Notes aller neueren Versionen) und Skipped.
    .EXAMPLE   Get-DUSelfUpdate | Format-List Installed, Latest, UpdateAvailable, Url
    #>
    [CmdletBinding()]
    param([hashtable]$Config, [string]$ConfigPath)
    if (-not $Config) { $Config = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { try { Import-DUConfig } catch { @{} } } }
    $ctx = Get-DUSelfUpdateContext -Config $Config
    $st = Get-DUSelfUpdateState $ctx
    $wp = Get-DUSelfUpdateWebParams -Config $Config
    $pre = [bool]($Config.SelfUpdate -and $Config.SelfUpdate.IncludePrerelease)
    $list = @(Invoke-RestMethod @wp -Uri "https://api.github.com/repos/$($ctx.Repository)/releases?per_page=30" -Headers @{ Accept = 'application/vnd.github+json' })
    if ($list.Count -eq 1 -and $list[0] -is [array]) { $list = @($list[0]) }
    $inst = ConvertTo-DUSelfUpdateVersion $ctx.Installed
    $rel = foreach ($r in $list) {
        if ($r.draft -or ($r.prerelease -and -not $pre)) { continue }
        $v = ConvertTo-DUSelfUpdateVersion $r.tag_name; if (-not $v) { continue }
        $zip = @($r.assets | Where-Object { $_.name -match "-v$([regex]::Escape($v.ToString()))\.zip$" }) | Select-Object -First 1
        if (-not $zip) { continue }
        $sha = @($r.assets | Where-Object { $_.name -eq "$($zip.name).sha512" }) | Select-Object -First 1
        [pscustomobject]@{ Version = $v; Tag = [string]$r.tag_name; Name = [string]$r.name; Notes = [string]$r.body; Published = [string]$r.published_at; Url = [string]$r.html_url
                           ZipName = [string]$zip.name; ZipUrl = [string]$zip.browser_download_url; ZipSize = [long]$zip.size; ShaUrl = $(if ($sha) { [string]$sha.browser_download_url } else { '' }); Prerelease = [bool]$r.prerelease }
    }
    $rel = @($rel | Sort-Object Version -Descending)
    $latest = $rel | Select-Object -First 1
    $newer = @($rel | Where-Object { $inst -and $_.Version -gt $inst })
    $avail = [bool]($latest -and $inst -and $latest.Version -gt $inst)
    $st.LastCheck = (Get-Date).ToString('s'); $st.Latest = $(if ($latest) { $latest.Version.ToString() } else { '' })
    Save-DUSelfUpdateState $ctx $st
    $notes = (@($newer | ForEach-Object { "=== $($_.Tag)$(if ($_.Published) { ' vom ' + ([datetime]$_.Published).ToString('dd.MM.yyyy') }) ===`r`n$(($_.Notes -replace "`r?`n", "`r`n").Trim())" }) -join "`r`n`r`n")
    [pscustomobject]@{
        Product         = $ctx.Product
        Repository      = $ctx.Repository
        Installed       = $ctx.Installed
        Latest          = $(if ($latest) { $latest.Version.ToString() } else { '' })
        UpdateAvailable = $avail
        Skipped         = [bool]($avail -and [string]$st.Skip -eq $latest.Version.ToString())
        Published       = $(if ($latest) { $latest.Published } else { '' })
        Url             = $(if ($latest) { $latest.Url } else { "https://github.com/$($ctx.Repository)/releases" })
        ZipName         = $(if ($latest) { $latest.ZipName } else { '' })
        ZipSizeKB       = $(if ($latest) { [math]::Round($latest.ZipSize / 1KB) } else { 0 })
        HasChecksum     = [bool]($latest -and $latest.ShaUrl)
        NewerVersions   = @($newer | ForEach-Object { $_.Version.ToString() })
        Notes           = $notes
        Release         = $latest
    }
}

function Test-DUSelfUpdateDue {
    <#
    .SYNOPSIS  $true, wenn laut SelfUpdate.Mode/IntervalHours eine automatische Abfrage fällig ist (für die Oberfläche).
    #>
    [CmdletBinding()]
    param([hashtable]$Config)
    if (-not $Config) { $Config = try { Import-DUConfig } catch { @{} } }
    $su = if ($Config.SelfUpdate) { $Config.SelfUpdate } else { @{} }
    $mode = if ($su.Mode) { [string]$su.Mode } else { 'Ask' }
    if ($mode -eq 'Off') { return $false }
    $hours = if ($su.IntervalHours) { [double]$su.IntervalHours } else { 24 }
    $st = Get-DUSelfUpdateState (Get-DUSelfUpdateContext -Config $Config)
    $last = [datetime]::MinValue; if ($st.LastCheck) { try { $last = [datetime]$st.LastCheck } catch { } }
    ((Get-Date) - $last).TotalHours -ge $hours
}

function Set-DUSelfUpdateSkip {
    <#
    .SYNOPSIS  Diese Version nicht mehr automatisch anbieten (leer = wieder anbieten). Manuell bleibt sie installierbar.
    #>
    [CmdletBinding()]
    param([string]$Version = '')
    $ctx = Get-DUSelfUpdateContext -Config $(try { Import-DUConfig } catch { @{} })
    $st = Get-DUSelfUpdateState $ctx; $st.Skip = $Version; Save-DUSelfUpdateState $ctx $st
    Write-DUSelfUpdateLog $ctx $(if ($Version) { "Version $Version wird übersprungen (keine automatische Nachfrage)." } else { 'Übersprungene Version zurückgesetzt.' })
}

function Get-DUSelfUpdateNotice {
    <#
    .SYNOPSIS  Liefert einmalig das Ergebnis der letzten Aktualisierung (für die Meldung nach dem Neustart) und löscht den Hinweis.
    #>
    [CmdletBinding()]
    param()
    $ctx = Get-DUSelfUpdateContext -Config @{}
    $st = Get-DUSelfUpdateState $ctx
    if (-not $st.Notice) { return }
    $n = $st.Notice; $st.Notice = $null; Save-DUSelfUpdateState $ctx $st
    $n
}

function Install-DUSelfUpdate {
    <#
    .SYNOPSIS  Installiert die neueste (oder eine bestimmte) Version aus GitHub über die vorhandene Installation – erst nach Genehmigung.
    .DESCRIPTION
        1. ZIP und .sha512 des Releases laden, Prüfsumme muss stimmen (ohne .sha512 kein Update).
        2. Inhalt prüfen: gleiches Modul (GUID), gleiche Edition, Versionsnummer = Release.
        3. Vorschau (-WhatIf): welche Programmdateien neu/geändert sind. Geschützt und nie angefasst:
           Config\ (eigene Konfiguration, Freigaben, Sperrliste, Zugangsdaten, Sicherungen), Cache, Reports, Logs.
        4. Geänderte Dateien nach Config\Backup\Programm_<Zeit>_v<alt> sichern, dann tauschen.
           Schlägt eine Datei fehl, wird automatisch zurückgesichert.
        Danach Oberfläche neu starten; die Migration der neuen Version läuft beim Start (ändert keine Einstellungen).
    .EXAMPLE   Install-DUSelfUpdate -WhatIf
    .EXAMPLE   Install-DUSelfUpdate -Confirm:$false
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([string]$Version, [hashtable]$Config, [string]$ConfigPath)
    if (-not $Config) { $Config = if ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { try { Import-DUConfig } catch { @{} } } }
    $ctx = Get-DUSelfUpdateContext -Config $Config
    $info = Get-DUSelfUpdate -Config $Config
    $r = $info.Release
    if ($Version) {
        # bestimmte Version (auch zum Wiederholen derselben Version)
        $wp = Get-DUSelfUpdateWebParams -Config $Config
        $tag = if ($Version -match '^[vV]') { $Version } else { "v$Version" }
        $x = Invoke-RestMethod @wp -Uri "https://api.github.com/repos/$($ctx.Repository)/releases/tags/$tag" -Headers @{ Accept = 'application/vnd.github+json' }
        $v = ConvertTo-DUSelfUpdateVersion $x.tag_name
        $zip = @($x.assets | Where-Object { $_.name -match "-v$([regex]::Escape([string]$v))\.zip$" }) | Select-Object -First 1
        $sha = if ($zip) { @($x.assets | Where-Object { $_.name -eq "$($zip.name).sha512" }) | Select-Object -First 1 }
        if (-not $v -or -not $zip) { throw "Release $tag hat kein passendes ZIP." }
        $r = [pscustomobject]@{ Version = $v; Tag = [string]$x.tag_name; ZipName = [string]$zip.name; ZipUrl = [string]$zip.browser_download_url; ShaUrl = $(if ($sha) { [string]$sha.browser_download_url } else { '' }); Url = [string]$x.html_url }
    }
    elseif (-not $info.UpdateAvailable) {
        Write-DULog "$($ctx.Product) ist aktuell (installiert $($ctx.Installed), neueste auf GitHub: $(if ($info.Latest) { $info.Latest } else { '-' }))." 'OK'
        return [pscustomobject]@{ Ok = $true; Installed = $false; From = $ctx.Installed; To = $ctx.Installed; Message = 'Keine neuere Version.' }
    }
    if (-not $r.ShaUrl) { throw "Release $($r.Tag) hat keine Prüfsumme ($($r.ZipName).sha512) - aus Sicherheitsgründen keine Installation." }

    # --- 1. laden und prüfen (temporär, ändert nichts an der Installation)
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ("DUSelfUpdate_" + (Get-Date -Format 'yyyyMMdd_HHmmss'))
    [System.IO.Directory]::CreateDirectory($work) | Out-Null
    try {
        $wp = Get-DUSelfUpdateWebParams -Config $Config; $wp.TimeoutSec = 600
        $zipFile = Join-Path $work $r.ZipName
        Write-DULog "Lade $($r.ZipName) ($($r.Tag)) von GitHub ..."
        Invoke-WebRequest @wp -Uri $r.ZipUrl -OutFile $zipFile | Out-Null
        $c = (Invoke-WebRequest @wp -Uri $r.ShaUrl).Content
        $shaText = if ($c -is [byte[]]) { [System.Text.Encoding]::ASCII.GetString($c) } else { [string]$c }
        $want = ([regex]::Match($shaText, '\b[0-9a-fA-F]{128}\b')).Value.ToLower()
        $have = Get-DUSha512File $zipFile
        if (-not $want -or $want -ne $have) { throw "Prüfsumme stimmt nicht (erwartet $want, geladen $have) - Installation abgebrochen." }
        Write-DULog "Prüfsumme SHA-512 stimmt." 'OK'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $ex = Join-Path $work 'x'
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zipFile, $ex)
        $top = @(Get-ChildItem -LiteralPath $ex -Directory | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'DomainUpdate\DomainUpdate.psd1') }) | Select-Object -First 1
        if (-not $top) { if (Test-Path -LiteralPath (Join-Path $ex 'DomainUpdate\DomainUpdate.psd1')) { $top = Get-Item -LiteralPath $ex } else { throw 'Das ZIP enthält kein Modul DomainUpdate.' } }
        $src = $top.FullName
        $nm = Import-PowerShellDataFile (Join-Path $src 'DomainUpdate\DomainUpdate.psd1')
        if ([string]$nm.GUID -ne $ctx.Guid) { throw "Das ZIP enthält ein anderes Modul (GUID $($nm.GUID)) - Installation abgebrochen." }
        $nEd = Join-Path $src 'DomainUpdate\Edition.psd1'
        $nLokal = $false; $nVer = [string]$nm.ModuleVersion
        if (Test-Path -LiteralPath $nEd) { $e = Import-PowerShellDataFile $nEd; $nLokal = ([string]$e.Edition -eq 'Lokal'); if ($nLokal) { $nVer = [string]$e.Version } }
        if ($nLokal -ne $ctx.IsLokal) { throw "Das ZIP ist eine andere Ausgabe ($(if ($nLokal) { 'Lokal-Update-Tool' } else { 'WinDomain Toolkit' })) - Installation abgebrochen." }
        if ((ConvertTo-DUSelfUpdateVersion $nVer) -ne $r.Version) { throw "Versionsnummer im ZIP ($nVer) passt nicht zum Release $($r.Tag) - Installation abgebrochen." }

        # --- 2. Plan
        $plan = foreach ($f in Get-ChildItem -LiteralPath $src -Recurse -File -Force) {
            $rel = $f.FullName.Substring($src.Length).TrimStart('\', '/')
            if ($rel -match $script:DUSelfUpdateProtect) { continue }
            $dst = Join-Path $ctx.Root $rel
            $act = if (-not (Test-Path -LiteralPath $dst)) { 'Neu' } elseif ((Get-DUSha512File $dst) -ne (Get-DUSha512File $f.FullName)) { 'Geändert' } else { '' }
            if ($act) { [pscustomobject]@{ Aktion = $act; Datei = $rel; Quelle = $f.FullName; Ziel = $dst } }
        }
        $plan = @($plan)
        $workerChanged = [bool]($plan | Where-Object { $_.Datei -match 'Private[\\/](Worker|Install-DUClient)\.ps1$' })
        $signed = $false; try { $signed = [bool](Select-String -LiteralPath (Join-Path $script:ModuleRoot 'DomainUpdate.psm1') -Pattern '# SIG # Begin signature block' -SimpleMatch -Quiet) } catch { }
        $what = "$($ctx.Product) $($ctx.Installed) -> $($r.Version): $(@($plan | Where-Object Aktion -eq 'Geändert').Count) Dateien geändert, $(@($plan | Where-Object Aktion -eq 'Neu').Count) neu (Konfiguration und Daten bleiben unverändert)"
        if (-not $PSCmdlet.ShouldProcess($ctx.Root, $what)) {
            Write-DULog "Vorschau: $what"
            return $plan | Select-Object Aktion, Datei
        }

        # --- 3. sichern und tauschen
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $bak = Join-Path $ctx.BackupDir "Programm_$($stamp)_v$($ctx.Installed)"
        [System.IO.Directory]::CreateDirectory($bak) | Out-Null
        foreach ($p in $plan | Where-Object Aktion -eq 'Geändert') {
            $b = Join-Path $bak $p.Datei; [System.IO.Directory]::CreateDirectory((Split-Path $b)) | Out-Null
            [System.IO.File]::Copy($p.Ziel, $b, $true)
        }
        $manifest = [pscustomobject]@{ From = $ctx.Installed; To = $r.Version.ToString(); Date = (Get-Date).ToString('s'); Root = $ctx.Root
                                       Changed = @($plan | Where-Object Aktion -eq 'Geändert' | ForEach-Object Datei); Added = @($plan | Where-Object Aktion -eq 'Neu' | ForEach-Object Datei) }
        [System.IO.File]::WriteAllText((Join-Path $bak 'selbstupdate.json'), ($manifest | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($true)))
        Write-DUSelfUpdateLog $ctx "Starte $what. Sicherung: $bak"
        $done = New-Object System.Collections.Generic.List[object]
        try {
            foreach ($p in $plan) {
                [System.IO.Directory]::CreateDirectory((Split-Path $p.Ziel)) | Out-Null
                $ok = $false
                for ($i = 1; $i -le 5 -and -not $ok; $i++) {
                    try { [System.IO.File]::Copy($p.Quelle, $p.Ziel, $true); $ok = $true }
                    catch { if ($i -eq 5) { throw "$($p.Datei): $($_.Exception.Message)" }; Start-Sleep -Milliseconds (400 * $i) }
                }
                $done.Add($p)
                try { Unblock-File -LiteralPath $p.Ziel -Confirm:$false -WhatIf:$false -ErrorAction SilentlyContinue } catch { }
            }
        }
        catch {
            $err = $_.Exception.Message
            Write-DUSelfUpdateLog $ctx "Fehler beim Tausch ($err) - stelle $($done.Count) Dateien wieder her." 'ERROR'
            foreach ($p in $done) {
                try { if ($p.Aktion -eq 'Geändert') { [System.IO.File]::Copy((Join-Path $bak $p.Datei), $p.Ziel, $true) } else { [System.IO.File]::Delete($p.Ziel) } } catch { Write-DUSelfUpdateLog $ctx "Wiederherstellen von $($p.Datei) fehlgeschlagen: $($_.Exception.Message)" 'ERROR' }
            }
            throw "Aktualisierung abgebrochen, alter Stand wiederhergestellt: $err"
        }
        $hints = @()
        if ($signed) { $hints += 'Die Skripte waren signiert: bitte neu signieren (Einrichtung > Skripte signieren), falls die Ausführungsrichtlinie AllSigned gilt.' }
        if ($workerChanged -and -not $ctx.IsLokal) { $hints += 'Der Worker für die Clients hat sich geändert: Client-Paket neu veröffentlichen (Publish-DUWorkerPackage), falls er per GPO verteilt wird; per Push verteilte Worker werden beim nächsten Lauf aktualisiert.' }
        $st = Get-DUSelfUpdateState $ctx
        $st.Skip = ''
        $st.LastInstall = [pscustomobject]@{ From = $ctx.Installed; To = $r.Version.ToString(); Date = (Get-Date).ToString('s'); Backup = $bak }
        $st.Notice = [pscustomobject]@{ From = $ctx.Installed; To = $r.Version.ToString(); Date = (Get-Date).ToString('s'); Backup = $bak; Files = $plan.Count; WorkerChanged = $workerChanged; Hints = @($hints); Url = $r.Url }
        Save-DUSelfUpdateState $ctx $st
        Write-DUSelfUpdateLog $ctx "$($ctx.Product) auf $($r.Version) aktualisiert ($($plan.Count) Dateien). Bitte neu starten." 'OK'
        [pscustomobject]@{ Ok = $true; Installed = $true; From = $ctx.Installed; To = $r.Version.ToString(); Files = $plan.Count; Backup = $bak; WorkerChanged = $workerChanged; Hints = @($hints); Url = $r.Url
                           Message = "Aktualisiert auf $($r.Version). Oberfläche bzw. Fenster neu starten, damit die neue Version läuft." }
    }
    finally { try { [System.IO.Directory]::Delete($work, $true) } catch { } }
}

function Get-DUSelfUpdateBackup {
    <#
    .SYNOPSIS  Listet die Programmsicherungen der Selbstaktualisierung (neueste zuerst).
    #>
    [CmdletBinding()]
    param()
    $ctx = Get-DUSelfUpdateContext -Config @{}
    if (-not (Test-Path -LiteralPath $ctx.BackupDir)) { return }
    foreach ($d in Get-ChildItem -LiteralPath $ctx.BackupDir -Directory -Filter 'Programm_*' | Sort-Object Name -Descending) {
        $m = $null; $mf = Join-Path $d.FullName 'selbstupdate.json'
        if (Test-Path -LiteralPath $mf) { try { $m = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json } catch { } }
        if (-not $m) { continue }
        [pscustomobject]@{ Backup = $d.FullName; Von = [string]$m.From; Auf = [string]$m.To; Datum = [string]$m.Date; Geaendert = @($m.Changed).Count; Neu = @($m.Added).Count }
    }
}

function Restore-DUSelfUpdate {
    <#
    .SYNOPSIS  Macht eine Selbstaktualisierung rückgängig (Standard: die letzte): geänderte Dateien zurück, neu hinzugekommene entfernt.
               Konfiguration und Daten bleiben unverändert.
    .EXAMPLE   Restore-DUSelfUpdate -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([string]$Backup)
    $ctx = Get-DUSelfUpdateContext -Config @{}
    if (-not $Backup) { $Backup = @(Get-DUSelfUpdateBackup | Select-Object -First 1).Backup }
    if (-not $Backup -or -not (Test-Path -LiteralPath (Join-Path $Backup 'selbstupdate.json'))) { throw 'Keine Sicherung einer Selbstaktualisierung gefunden.' }
    $m = Get-Content -LiteralPath (Join-Path $Backup 'selbstupdate.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $cur = $ctx.Installed
    if ([string]$m.To -ne $cur) { Write-DULog "Hinweis: Diese Sicherung stammt von der Aktualisierung $($m.From) -> $($m.To), installiert ist $cur." 'WARN' }
    $what = "$($ctx.Product) zurück auf $($m.From): $(@($m.Changed).Count) Dateien zurücksichern, $(@($m.Added).Count) neue Dateien entfernen"
    if (-not $PSCmdlet.ShouldProcess($ctx.Root, $what)) { Write-DULog "Vorschau: $what"; return [pscustomobject]@{ Backup = $Backup; Von = $m.To; Auf = $m.From; Geaendert = @($m.Changed); Neu = @($m.Added) } }
    $err = @()
    foreach ($rel in @($m.Changed)) {
        if (-not $rel -or $rel -match $script:DUSelfUpdateProtect) { continue }
        try { $dst = Join-Path $ctx.Root $rel; [System.IO.Directory]::CreateDirectory((Split-Path $dst)) | Out-Null; [System.IO.File]::Copy((Join-Path $Backup $rel), $dst, $true) } catch { $err += "$rel : $($_.Exception.Message)" }
    }
    foreach ($rel in @($m.Added)) {
        if (-not $rel -or $rel -match $script:DUSelfUpdateProtect) { continue }
        try { $dst = Join-Path $ctx.Root $rel; if (Test-Path -LiteralPath $dst) { [System.IO.File]::Delete($dst) } } catch { $err += "$rel : $($_.Exception.Message)" }
    }
    $st = Get-DUSelfUpdateState $ctx
    $st.Skip = [string]$m.To
    $st.Notice = [pscustomobject]@{ From = [string]$m.To; To = [string]$m.From; Date = (Get-Date).ToString('s'); Backup = $Backup; Files = @($m.Changed).Count + @($m.Added).Count; WorkerChanged = $false; Hints = @("Version $($m.To) wird nicht mehr automatisch angeboten."); Url = '' ; Restored = $true }
    Save-DUSelfUpdateState $ctx $st
    Write-DUSelfUpdateLog $ctx "Zurück auf $($m.From) (Sicherung $Backup)$(if ($err) { " - Fehler: $($err -join '; ')" })" $(if ($err) { 'WARN' } else { 'OK' })
    [pscustomobject]@{ Ok = -not $err; From = [string]$m.To; To = [string]$m.From; Errors = @($err); Message = "Zurück auf $($m.From). Oberfläche bzw. Fenster neu starten." }
}
