# =============================================================================
#  Freigaben (ab v5.1.0): Windows-Funktionsupdates (z. B. Windows 11 26H2) und
#  große Versionssprünge bei winget (neue Hauptversion) gezielt genehmigen,
#  zurückstellen oder sperren - für alle Computer, einzelne Ringe oder Computer.
#
#  Ablage: Config\Approvals.json (Daten, wird bei Updates nie überschrieben)
#  Eintrag: Key, Type (FeatureUpdate|Winget), Id ('Windows 11' bzw. winget-Id, Wildcards erlaubt),
#           Version ('26H2' bzw. Hauptversion '25' oder '*'), Status (Approved|Deferred|Blocked),
#           From (yyyy-MM-dd: Genehmigt ab / Zurückgestellt bis), Rings, Computers, Reason, By, At
#  Der Worker (ab 3.6.0) wertet die Liste auf dem Client aus und setzt die
#  Microsoft-Richtlinie TargetReleaseVersion (Zielversion für Funktionsupdates).
# =============================================================================

$script:DUApprovalStatusText = @{ Approved = 'Genehmigt'; Deferred = 'Zurückgestellt'; Blocked = 'Gesperrt' }
$script:DUApprovalTypeText = @{ FeatureUpdate = 'Windows-Funktionsupdate'; Winget = 'winget Hauptversion' }
$script:DUWindowsReleaseUrl = 'https://learn.microsoft.com/windows/release-health/windows11-release-information'

function Get-DUApprovalFile {
    param([hashtable]$Config)
    $dir = if ($Config -and $Config._ConfigDir) { $Config._ConfigDir } else { Join-Path $script:ModuleRoot 'Config' }
    Join-Path $dir 'Approvals.json'
}

function ConvertTo-DUApprovalStatus([string]$Status) {
    # nimmt deutsche oder englische Bezeichnungen an
    switch -Regex ($Status) {
        '^(Approved|Genehmigt|Freigegeben|G)$'      { 'Approved'; break }
        '^(Deferred|Zur(ü|ue)ckgestellt|Z)$'        { 'Deferred'; break }
        '^(Blocked|Gesperrt|S)$'                    { 'Blocked'; break }
        default { throw "Unbekannter Status '$Status' (Genehmigt, Zurückgestellt oder Gesperrt)." }
    }
}

function Get-DUApprovalEffective {
    # Wirksamer Zustand eines Eintrags heute: Approved | Deferred | Blocked (mit Text)
    param($Entry, [datetime]$Now = (Get-Date))
    $from = $null; if ([string]$Entry.From) { try { $from = [datetime]::ParseExact([string]$Entry.From, 'yyyy-MM-dd', $null) } catch { } }
    switch ([string]$Entry.Status) {
        'Blocked'  { return [pscustomobject]@{ State = 'Blocked'; Text = 'Gesperrt' } }
        'Approved' {
            if ($from -and $from -gt $Now.Date) { return [pscustomobject]@{ State = 'Deferred'; Text = "Genehmigt ab $($from.ToString('dd.MM.yyyy'))" } }
            return [pscustomobject]@{ State = 'Approved'; Text = 'Genehmigt' }
        }
        'Deferred' {
            if (-not $from) { return [pscustomobject]@{ State = 'Deferred'; Text = 'Zurückgestellt (ohne Datum)' } }
            if ($from -le $Now.Date) { return [pscustomobject]@{ State = 'Approved'; Text = "Genehmigt (zurückgestellt bis $($from.ToString('dd.MM.yyyy')))" } }
            return [pscustomobject]@{ State = 'Deferred'; Text = "Zurückgestellt bis $($from.ToString('dd.MM.yyyy'))" }
        }
    }
    [pscustomobject]@{ State = 'None'; Text = '' }
}

function Get-DUApproval {
    <#
    .SYNOPSIS  Listet die Freigaben für Windows-Funktionsupdates und winget-Hauptversionen (Config\Approvals.json).
    .EXAMPLE   Get-DUApproval | Format-Table Typ, Id, Version, Status, Gilt, Bereich
    #>
    [CmdletBinding()]
    param([string]$ConfigPath, [hashtable]$Config, [ValidateSet('FeatureUpdate', 'Winget')][string]$Type, [datetime]$Now = (Get-Date))
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $f = Get-DUApprovalFile $cfg
    if (-not (Test-Path $f)) { return }
    foreach ($a in @(Read-DUJsonArray -Path $f)) {
        if (-not $a -or ($Type -and $a.Type -ne $Type)) { continue }
        $eff = Get-DUApprovalEffective $a $Now
        $scope = @()
        if (@($a.Rings | Where-Object { $_ })) { $scope += 'Ring ' + (@($a.Rings) -join ', ') }
        if (@($a.Computers | Where-Object { $_ })) { $scope += (@($a.Computers) -join ', ') }
        [pscustomobject]@{
            Key = [string]$a.Key; Type = [string]$a.Type; Typ = $script:DUApprovalTypeText[[string]$a.Type]
            Id = [string]$a.Id; Version = [string]$a.Version
            Status = [string]$a.Status; StatusText = $script:DUApprovalStatusText[[string]$a.Status]
            From = [string]$a.From; Gilt = $eff.Text; Effective = $eff.State
            Rings = @($a.Rings | Where-Object { $_ }); Computers = @($a.Computers | Where-Object { $_ })
            Bereich = if ($scope) { $scope -join '; ' } else { 'alle Computer' }
            Reason = [string]$a.Reason; By = [string]$a.By; At = [string]$a.At
        }
    }
}

function Save-DUApprovalList {
    param([hashtable]$Config, [object[]]$List)
    $f = Get-DUApprovalFile $Config
    if (Test-Path $f) {
        $bdir = Join-Path (Split-Path $f) 'Backup'; New-Item -ItemType Directory -Path $bdir -Force | Out-Null
        Copy-Item -LiteralPath $f -Destination (Join-Path $bdir ('Approvals_{0:yyyyMMdd_HHmmss}.json' -f (Get-Date))) -Force
        # nur die letzten 30 Sicherungen behalten
        Get-ChildItem $bdir -Filter 'Approvals_*.json' | Sort-Object Name -Descending | Select-Object -Skip 30 | Remove-Item -Force -ErrorAction SilentlyContinue
    }
    $clean = @(foreach ($a in @($List)) {
            if (-not $a) { continue }
            [ordered]@{ Key = [string]$a.Key; Type = [string]$a.Type; Id = [string]$a.Id; Version = [string]$a.Version; Status = [string]$a.Status
                From = [string]$a.From; Rings = @($a.Rings | Where-Object { $_ }); Computers = @($a.Computers | Where-Object { $_ })
                Reason = [string]$a.Reason; By = [string]$a.By; At = [string]$a.At }
        })
    ConvertTo-Json -InputObject @($clean) -Depth 4 | Set-Content -Path $f -Encoding UTF8
}

function Set-DUApproval {
    <#
    .SYNOPSIS  Genehmigt, stellt zurück oder sperrt ein Windows-Funktionsupdate bzw. eine neue winget-Hauptversion.
    .PARAMETER Type     FeatureUpdate (Windows) oder Winget
    .PARAMETER Id       'Windows 11' (Standard bei FeatureUpdate) bzw. winget-Id, z. B. '7zip.7zip' (Wildcards erlaubt)
    .PARAMETER Version  Windows: '26H2'. winget: neue Hauptversion, z. B. '25', oder '*' = jede Hauptversion
    .PARAMETER Status   Genehmigt (Approved), Zurückgestellt (Deferred) oder Gesperrt (Blocked)
    .PARAMETER From     Genehmigt: gilt erst ab diesem Tag. Zurückgestellt: bis zu diesem Tag, danach automatisch genehmigt.
    .PARAMETER Ring     Nur für diese Ringe (Rings.List), z. B. 'Pilot'. Leer = alle Computer.
    .PARAMETER ComputerName  Nur für diese Computer.
    .EXAMPLE   Set-DUApproval -Type FeatureUpdate -Version 26H2 -Status Genehmigt -Ring Pilot
    .EXAMPLE   Set-DUApproval -Type FeatureUpdate -Version 26H2 -Status Zurückgestellt -From 2027-01-15
    .EXAMPLE   Set-DUApproval -Type Winget -Id 7zip.7zip -Version 25 -Status Genehmigt
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][ValidateSet('FeatureUpdate', 'Winget')][string]$Type,
        [string]$Id, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Status,
        [object]$From, [string[]]$Ring, [string[]]$ComputerName, [string]$Reason,
        [string]$ConfigPath, [hashtable]$Config, [switch]$PassThru
    )
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    $st = ConvertTo-DUApprovalStatus $Status
    if ($Type -eq 'FeatureUpdate') {
        if (-not $Id) { $Id = if ($cfg.FeatureUpdates -and $cfg.FeatureUpdates.ProductVersion) { [string]$cfg.FeatureUpdates.ProductVersion } else { 'Windows 11' } }
        $Version = $Version.Trim().ToUpper()
        if ($Version -notmatch '^\d{2}H\d$') { throw "Windows-Version bitte im Format 26H2 angeben, nicht '$Version'." }
        if ($Id -notin 'Windows 10', 'Windows 11') { throw "Produkt bitte 'Windows 11' oder 'Windows 10', nicht '$Id'." }
    }
    else {
        if (-not $Id) { throw 'Für winget bitte die Paket-Id angeben (z. B. 7zip.7zip).' }
        $Version = $Version.Trim()
        if ($Version -ne '*' -and $Version -notmatch '^\d+$') { throw "Hauptversion bitte als Zahl (z. B. 25) oder * angeben, nicht '$Version'." }
    }
    $fromText = ''
    if ($From) {
        $d = if ($From -is [datetime]) { $From } else {
            $t = [string]$From; $p = $null
            foreach ($fmt in 'yyyy-MM-dd', 'dd.MM.yyyy', 'd.M.yyyy') { try { $p = [datetime]::ParseExact($t, $fmt, $null); break } catch { } }
            if (-not $p) { throw "Datum '$t' nicht erkannt (TT.MM.JJJJ)." }; $p }
        $fromText = $d.ToString('yyyy-MM-dd')
    }
    if ($Ring) {
        $known = @($cfg.Rings.List | ForEach-Object { [string]$_.Name })
        foreach ($r in $Ring) { if ($known -notcontains $r) { throw "Ring '$r' ist nicht konfiguriert (vorhanden: $($known -join ', '))." } }
    }
    $comp = @($ComputerName | Where-Object { $_ } | ForEach-Object { ($_ -split '\.')[0].ToUpper() } | Sort-Object -Unique)
    $rings = @($Ring | Where-Object { $_ } | Sort-Object -Unique)
    $scopeKey = "$($rings -join ',')|$($comp -join ',')"
    $list = [System.Collections.Generic.List[object]]::new()
    $old = $null
    foreach ($a in @(Get-DUApproval -Config $cfg)) {
        if ($a.Type -eq $Type -and $a.Id -eq $Id -and $a.Version -eq $Version -and "$(@($a.Rings) -join ',')|$(@($a.Computers) -join ',')" -eq $scopeKey) { $old = $a; continue }
        $list.Add($a)
    }
    $entry = [pscustomobject]@{ Key = $(if ($old) { $old.Key } else { [guid]::NewGuid().ToString('N').Substring(0, 12) })
        Type = $Type; Id = $Id; Version = $Version; Status = $st; From = $fromText; Rings = $rings; Computers = $comp
        Reason = $Reason; By = $env:USERNAME; At = (Get-Date -Format 'yyyy-MM-dd HH:mm') }
    $list.Add($entry)
    $what = "$($script:DUApprovalTypeText[$Type]) $Id $Version -> $($script:DUApprovalStatusText[$st])$(if ($fromText) { " ($fromText)" })$(if ($rings -or $comp) { ' für ' + (@($(if ($rings) { 'Ring ' + ($rings -join ', ') }), $(if ($comp) { $comp -join ', ' })) | Where-Object { $_ }) -join '; ' })"
    if ($PSCmdlet.ShouldProcess((Get-DUApprovalFile $cfg), $what)) {
        Save-DUApprovalList -Config $cfg -List $list
        Write-DULog "Freigabe: $what" 'OK'
        if ($PassThru) { Get-DUApproval -Config $cfg | Where-Object Key -eq $entry.Key }
    }
}

function Remove-DUApproval {
    <#
    .SYNOPSIS  Entfernt Freigabe-Einträge (per Key aus Get-DUApproval). Danach gilt wieder: Freigabe nötig.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory, ValueFromPipelineByPropertyName)][string[]]$Key, [string]$ConfigPath, [hashtable]$Config)
    begin { $keys = @() }
    process { $keys += $Key }
    end {
        $cfg = Get-DUConfigOrDefault $Config $ConfigPath
        $all = @(Get-DUApproval -Config $cfg)
        $rest = @($all | Where-Object { $keys -notcontains $_.Key })
        $gone = @($all | Where-Object { $keys -contains $_.Key })
        if (-not $gone) { Write-DULog 'Freigabe: nichts zu entfernen.' 'WARN'; return }
        if ($PSCmdlet.ShouldProcess((Get-DUApprovalFile $cfg), "$($gone.Count) Freigaben entfernen")) {
            Save-DUApprovalList -Config $cfg -List $rest
            foreach ($g in $gone) { Write-DULog "Freigabe entfernt: $($g.Typ) $($g.Id) $($g.Version) ($($g.Bereich))" 'OK' }
        }
    }
}

function Get-DURingMember {
    # Kurze Computernamen eines Rings (Computers-Liste oder AD-Abfrage über SearchBase)
    param([hashtable]$Config, [string]$Name)
    $ring = @($Config.Rings.List | Where-Object { $_.Name -eq $Name })[0]
    if (-not $ring) { return @() }
    if ($ring.Computers) { return @($ring.Computers | ForEach-Object { ($_ -split '\.')[0].ToUpper() }) }
    try {
        $type = if ($ring.Type) { $ring.Type } else { 'Workstations' }
        @(Get-DUTargetComputer -SearchBase $ring.SearchBase -Type $type -MaxLastLogonDays $Config.Targets.MaxLastLogonDays -ExcludeComputers $Config.Targets.ExcludeComputers |
            ForEach-Object { ([string]$(if ($_.Name) { $_.Name } else { $_.DNSHostName }) -split '\.')[0].ToUpper() })
    }
    catch { Write-DULog "Freigaben: Ring $Name konnte nicht aufgelöst werden ($($_.Exception.Message))." 'WARN'; @() }
}

function Get-DUApprovalJob {
    # Freigaben für den Worker-Job: Ringe werden in Computernamen aufgelöst, Datumsprüfung macht der Worker
    param([hashtable]$Config)
    $ringCache = @{}
    @(foreach ($a in @(Get-DUApproval -Config $Config)) {
            $comp = @($a.Computers)
            $rings = @($a.Rings)
            if ($rings) {
                foreach ($r in $rings) { if (-not $ringCache.ContainsKey($r)) { $ringCache[$r] = @(Get-DURingMember -Config $Config -Name $r) }; $comp += $ringCache[$r] }
                # Ring ohne auflösbare Mitglieder: Eintrag darf nicht zur Freigabe für alle werden
                if (-not @($comp | Where-Object { $_ })) { $comp = @('-KEIN-COMPUTER-') }
            }
            [ordered]@{ Type = $a.Type; Id = $a.Id; Version = $a.Version; Status = $a.Status; From = $a.From
                Computers = @($comp | Where-Object { $_ } | Sort-Object -Unique) }
        })
}

function Get-DULatestSummary {
    # Letzte Summary-Zeile je Computer (Summary.csv der Läufe der letzten x Tage)
    param([hashtable]$Config, [int]$Days = 60)
    $seen = @{}
    $dirs = @(Get-ChildItem -Path $Config.Reporting.OutputPath -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-$Days) -and (Test-Path (Join-Path $_.FullName 'Summary.csv')) } | Sort-Object Name -Descending)
    foreach ($d in $dirs) {
        foreach ($r in @(Import-Csv -Path (Join-Path $d.FullName 'Summary.csv') -Delimiter ';' -Encoding UTF8)) {
            $c = ([string]$r.ComputerName).ToUpper()
            if (-not $c -or $seen.ContainsKey($c) -or [string]$r.Status -eq 'Unreachable') { continue }
            $r | Add-Member -NotePropertyName Lauf -NotePropertyValue $d.Name -Force
            $seen[$c] = $r
        }
    }
    $seen.Values
}

function Get-DUApprovalRequest {
    <#
    .SYNOPSIS  Offene Anfragen: Funktionsupdates und winget-Hauptversionen, die laut letztem Lauf je Computer auf eine Freigabe warten.
    .EXAMPLE   Get-DUApprovalRequest | Format-Table Typ, Id, Version, Computer, Status
    #>
    [CmdletBinding()]
    param([string]$ConfigPath, [hashtable]$Config, [object[]]$Details, [int]$Days = 30)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $Details) { $Details = @(Get-DULatestDetails -Config $cfg -Days $Days) }
    $appr = @(Get-DUApproval -Config $cfg)
    $rows = foreach ($d in @($Details)) {
        $res = [string]$d.Result; $act = [string]$d.Action
        if ($d.Type -eq 'WindowsUpdate' -and ($act -like 'Skipped:Feature*' -or (($d.Name -match '(?i)feature update|funktionsupdate') -and $res -notlike 'Succeeded*'))) {
            $v = if ([string]$d.Name -match '(?i)\b(\d{2}H\d)\b') { $Matches[1].ToUpper() } else { '?' }
            $p = if ([string]$d.Name -match 'Windows 1[01]') { $Matches[0] } else { 'Windows 11' }
            [pscustomobject]@{ Type = 'FeatureUpdate'; Id = $p; Version = $v; Name = [string]$d.Name; Computer = ([string]$d.ComputerName).ToUpper(); From = ''; Result = $res }
        }
        elseif ($d.Type -eq 'Winget' -and $res -match '^(Freigabe nötig|Zurückgestellt|Gesperrt).*Hauptversion\s+(\d+)\s*->\s*(\d+)') {
            [pscustomobject]@{ Type = 'Winget'; Id = [string]$d.Id; Version = $Matches[3]; Name = [string]$d.Name; Computer = ([string]$d.ComputerName).ToUpper(); From = "$($d.Version)"; Result = $res }
        }
    }
    foreach ($g in @($rows | Group-Object { "$($_.Type)|$($_.Id)|$($_.Version)" } | Sort-Object Name)) {
        $f = $g.Group[0]
        $match = @($appr | Where-Object { $_.Type -eq $f.Type -and $f.Id -like $_.Id -and ($_.Version -eq $f.Version -or $_.Version -eq '*') })
        $state = if (-not $match) { 'Freigabe nötig' } else { (@($match | ForEach-Object { "$($_.Gilt)$(if ($_.Bereich -ne 'alle Computer') { " ($($_.Bereich))" })" }) -join '; ') }
        $pcs = @($g.Group | ForEach-Object { $_.Computer } | Sort-Object -Unique)
        [pscustomobject]@{
            Type = $f.Type; Typ = $script:DUApprovalTypeText[$f.Type]; Id = $f.Id; Version = $f.Version; Name = $f.Name
            VonVersion = (@($g.Group | ForEach-Object { $_.From } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
            Anzahl = $pcs.Count; Computer = ($pcs -join ', '); Status = $state
            Link = if ($f.Type -eq 'FeatureUpdate') { $script:DUWindowsReleaseUrl } else { "https://github.com/microsoft/winget-pkgs/tree/master/manifests/$($f.Id.Substring(0,1).ToLower())/$($f.Id -replace '\.', '/')" }
        }
    }
}

function Get-DUWindowsVersionStatus {
    <#
    .SYNOPSIS  Windows-Version je Computer (letzter Lauf) mit freigegebener Zielversion.
    .EXAMPLE   Get-DUWindowsVersionStatus | Format-Table Computer, Version, Ziel, Status
    #>
    [CmdletBinding()]
    param([string]$ConfigPath, [hashtable]$Config, [object[]]$Summary)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $Summary) { $Summary = @(Get-DULatestSummary -Config $cfg) }
    foreach ($s in @($Summary | Sort-Object ComputerName)) {
        $ver = [string]$s.WindowsVersion; $tgt = [string]$s.FeatureTarget
        $status = if ([string]$s.OS -like '*Server*') { 'Server' }
                  elseif (-not $ver) { 'unbekannt (Worker vor 3.6.0)' }
                  elseif ($tgt -and $tgt -ne $ver) { "Upgrade auf $tgt freigegeben" }
                  elseif ($tgt) { 'Version wird gehalten' }
                  else { '' }
        [pscustomobject]@{ Computer = [string]$s.ComputerName; OS = [string]$s.OS; Build = [string]$s.OSBuild; Version = $ver; Ziel = $tgt; Status = $status; Lauf = [string]$s.Lauf }
    }
}

function Get-DUFeatureVersionSuggestion {
    # Vorschläge für das Versionsfeld: bekannte Versionen aus den Läufen + Jahresversionen (xxH2) rund um heute
    param([hashtable]$Config, [datetime]$Now = (Get-Date))
    $y = $Now.Year % 100
    $list = @(($y - 2)..($y + 1) | ForEach-Object { '{0:D2}H2' -f $_ })
    try { $list += @(Get-DUApprovalRequest -Config $Config | Where-Object Type -eq 'FeatureUpdate' | ForEach-Object { $_.Version }) } catch { }
    try { $list += @(Get-DUWindowsVersionStatus -Config $Config | ForEach-Object { if ($_.Version -match '(\d{2}H\d)') { $Matches[1] } }) } catch { }
    @($list | Where-Object { $_ -match '^\d{2}H\d$' } | Sort-Object -Unique -Descending)
}
