# =============================================================================
# DomainUpdate - Netzwerkscan über Subnetze (v5.13): In jedem Netz, in dem dieser Server nicht selbst steht, führt ein verwalteter
# Windows-Computer aus diesem Netz den Scan aus. Nur von dort sind MAC-Adresse, Hersteller und Standardgateway sichtbar.
# Auf dem Computer wird nichts installiert oder gespeichert: Der Scan läuft einmalig über WinRM mit dem Konto des Toolkits.
# Ohne passenden Computer scannt dieser Server das Netz wie bisher über den Router, der Grund steht beim Netz (ScanNote).
# =============================================================================

# Diese Funktionen braucht der Scan auf dem fremden Computer. Es ist derselbe Code wie auf dem Server, keine zweite Fassung.
$script:DUSubnetScanParts = 'ConvertTo-DUPrefix', 'ConvertTo-DUNetwork', 'Test-DUIpInNetwork', 'ConvertTo-DUBerLength', 'ConvertTo-DUBerTlv', 'ConvertTo-DUBerInt', 'ConvertTo-DUBerOid', 'Read-DUBer',
    'ConvertFrom-DUBerOid', 'Get-DUSnmp', 'Get-DUSnmpDevice', 'Get-DUServiceNames', 'Get-DUWebUrl', 'Invoke-DUNetworkScan'
$script:DUNasRx = '(?i)synology|diskstation|rackstation|qnap|readynas|truenas|freenas|terramaster|linkstation|terastation|buffalo|asustor'

# Läuft auf dem Computer im Zielnetz. $Plan: Computername (kurz, groß) -> Netze. Ergebnis als JSON, damit WinRM die Geräteliste nicht kürzt.
$script:SubnetScanBody = {
    param([hashtable]$Plan, [string]$Community, [bool]$NoSnmp)
    function Write-DULog { }                 # keine Ausgaben im Ergebnis
    function Get-DUMacVendor { '' }          # den Hersteller ergänzt der Server aus seiner Liste
    $nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)
    $res = foreach ($net in @($Plan[[Environment]::MachineName.ToUpper()] | Where-Object { $_ })) {
        $o = [ordered]@{ Network = [string]$net; IP = ''; Gateway = ''; Error = ''; Devices = @() }
        try {
            $pre = 0; $gw = @()
            foreach ($a in $nics) {
                $ips = @($a.IPAddress); $masks = @($a.IPSubnet)
                for ($i = 0; $i -lt $ips.Count; $i++) {
                    if ($o.IP -or $ips[$i] -notmatch '^\d+\.' -or -not (Test-DUIpInNetwork $ips[$i] $net)) { continue }
                    $p = ConvertTo-DUPrefix $masks[$i]; if ($p -gt 30) { continue }   # /32: Einwahl (VPN), das Netz ist von hier nicht direkt sichtbar
                    $o.IP = $ips[$i]; $pre = $p; $gw = @(@($a.DefaultIPGateway) | Where-Object { $_ -match '^\d+\.' -and $_ -ne '0.0.0.0' -and (Test-DUIpInNetwork $_ $net) })
                }
            }
            if (-not $o.IP) { $o.Error = 'hat keine Netzwerkkarte in diesem Netz' }
            else {
                $o.Gateway = $gw -join ', '
                $sub = if ([int]($net -split '/')[1] -ge 22) { $net } else { "$($o.IP)/$([math]::Max(22, $pre))" }   # großes Netz: der Teil um diesen Computer
                $o.Devices = @(Invoke-DUNetworkScan -Subnet $sub -Gateway $gw -SnmpCommunity $Community -NoSnmp:$NoSnmp | Where-Object { Test-DUIpInNetwork $_.IP $net })
            }
        }
        catch { $o.Error = $_.Exception.Message }
        $o
    }
    [pscustomobject]@{ Json = (ConvertTo-Json -InputObject @($res) -Depth 5 -Compress) }
}

function Get-DUSubnetScanText {
    # Vollständiges Skript für den fremden Computer. Der Text ist je Version immer gleich, damit die Loganalyse ihn als eigenes Skript erkennt (OwnScripts.ps1).
    $body = $script:SubnetScanBody.ToString(); $i = $body.IndexOf("`n", $body.IndexOf('param(')) + 1
    $fn = foreach ($n in $script:DUSubnetScanParts) { "function $n {$((Get-Command $n -CommandType Function).Definition)}" }
    ($body.Substring(0, $i) + ($fn -join "`n") + "`n" + $body.Substring($i)).Trim()
}

function Get-DUSubnetHost {
    # AD-Computer mit bekannter Adresse im Netz: DNS, DHCP-Leases und letzter Scan. Zuerst Server, dann Arbeitsplätze, Domänencontroller zuletzt; zuletzt angemeldete zuerst.
    param([Parameter(Mandatory)]$Doc, [Parameter(Mandatory)][string]$Network, [object[]]$Last = @(), [string[]]$Exclude = @(), [int]$MaxDays = 60)
    $ipOf = @{}
    $add = { param($name, $ips) $k = (([string]$name) -split '\.')[0].ToUpper(); if (-not $k) { return }
        foreach ($ip in @(([string]$ips) -split '\s*,\s*' | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and (Test-DUIpInNetwork $_ $Network) })) { if (-not $ipOf[$k]) { $ipOf[$k] = $ip } } }
    foreach ($r in @($Doc.DnsRecords)) { if ($r) { & $add $r.Name $r.IP } }
    foreach ($s in @($Doc.Dhcp)) { foreach ($l in @($s.Leases)) { if ($l) { & $add $l.Name $l.IP } } }
    foreach ($r in @($Last | Where-Object { $_ -and $_.InAD -and [string]$_.Type -notlike '*keine Ping*' })) { & $add $r.Name $r.IP }
    $rank = @{ Server = 0; Client = 1; DC = 2 }
    @($Doc.Computers | Where-Object { $c = $_; $c -and $c.Enabled -and $ipOf[([string]$c.Name).ToUpper()] -and [string]$c.OS -like 'Windows*' -and $null -ne $c.InactiveDays -and [int]$c.InactiveDays -le $MaxDays -and -not @($Exclude | Where-Object { $c.Name -like $_ }).Count } |
        ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Target = $(if ($_.DNSHostName) { [string]$_.DNSHostName } else { [string]$_.Name }); IP = $ipOf[([string]$_.Name).ToUpper()]; Role = [string]$_.Role; Days = [int]$_.InactiveDays } } |
        Sort-Object @{ e = { $rank[$_.Role] } }, Days, Name)
}

function Invoke-DUSubnetScan {
    <#
    .SYNOPSIS  Lässt entfernte Netze von einem verwalteten Computer im jeweiligen Netz scannen (je Netz bis zu drei Versuche, alle Netze gleichzeitig).
    .OUTPUTS   Je Netz: Network, ScannedBy (leer = nicht gelungen), Gateway, Devices, Note
    #>
    param([Parameter(Mandatory)][string[]]$Network, [Parameter(Mandatory)]$Doc, [object[]]$Last = @(), [hashtable]$Config, [int]$Tries = 3)
    $nc = if ($Config -and $Config.Network) { $Config.Network } else { @{} }
    $ex = @(if ($Config -and $Config.Targets) { $Config.Targets.ExcludeComputers })
    $com = if ($nc.SnmpCommunity) { [string]$nc.SnmpCommunity } else { 'public' }
    $state = [ordered]@{}
    foreach ($n in @($Network | Select-Object -Unique)) {
        $fix = if ($nc.SubnetWorker) { [string]$nc.SubnetWorker[$n] } else { '' }
        $cand = if ($fix) { @([pscustomobject]@{ Name = ($fix -split '\.')[0]; Target = $fix }) } else { @(Get-DUSubnetHost -Doc $Doc -Network $n -Last $Last -Exclude $ex) }
        $state[$n] = @{ Cand = @($cand | Where-Object { -not (Test-DUIsLocal $_.Name) } | Select-Object -First $Tries); Fail = @(); Res = $null }
    }
    $text = [scriptblock]::Create((Get-DUSubnetScanText))
    for ($t = 0; $t -lt $Tries; $t++) {
        $plan = @{}; $target = @{}
        foreach ($n in $state.Keys) { $s = $state[$n]; if ($s.Res -or $s.Cand.Count -le $t) { continue }
            $k = $s.Cand[$t].Name.ToUpper(); $target[$k] = $s.Cand[$t].Target; $plan[$k] = @(@($plan[$k]) + $n | Where-Object { $_ }) }
        if (-not $plan.Count) { continue }
        Write-DULog "Netzwerkscan über Computer im jeweiligen Netz: $(@($plan.Keys | ForEach-Object { "$_ ($($plan[$_] -join ', '))" }) -join '; ') ..."
        $ans = @{}; foreach ($r in @(Invoke-DUOnTargets -ComputerName @($target.Values) -ScriptBlock $text -ArgumentList $plan, $com, ([bool]($nc.Snmp -eq $false)))) { $ans[((([string]$r.ComputerName) -split '\.')[0]).ToUpper()] = $r }
        foreach ($k in $plan.Keys) {
            $r = $ans[$k]; $err = ''; $list = @()
            if (-not $r) { $err = 'keine Antwort' } elseif (-not $r.Ok) { $err = (([string]$r.Error) -split "`r?`n")[0].TrimEnd('.', ' ') }
            else { try { $list = @(ConvertFrom-Json ([string]$r.Data.Json) | ForEach-Object { $_ }) } catch { $err = 'Antwort nicht lesbar' } }
            foreach ($n in $plan[$k]) {
                $x = @($list | Where-Object { $_.Network -eq $n })[0]
                $e = if ($err) { $err } elseif (-not $x) { 'kein Ergebnis' } else { [string]$x.Error }
                if ($e) { $state[$n].Fail += "$k ($e)"; Write-DULog "Netzwerkscan $n über $k nicht möglich: $e" 'WARN'; continue }
                $dev = @($x.Devices | Where-Object { $_ })
                foreach ($d in $dev) { $d.Network = $n; $d.Vendor = Get-DUMacVendor -Mac $d.Mac -Config $Config }
                $state[$n].Res = [pscustomobject]@{ Network = $n; ScannedBy = $k; Gateway = [string]$x.Gateway; Devices = $dev; Note = '' }
                Write-DULog "Netzwerkscan $n über ${k}: $($dev.Count) Geräte" 'OK'
            }
        }
    }
    foreach ($n in $state.Keys) {
        if ($state[$n].Res) { $state[$n].Res; continue }
        $why = if ($state[$n].Fail) { "Scan aus dem Netz heraus nicht möglich: $($state[$n].Fail -join '; ')." } else { 'In diesem Netz ist kein verwalteter Windows-Computer bekannt.' }
        [pscustomobject]@{ Network = $n; ScannedBy = ''; Gateway = ''; Devices = @(); Note = "$why Über den Router gescannt, daher ohne MAC-Adressen und Hersteller." }
    }
}

function Find-DUProbableGateway {
    # Kein Gateway bekannt (DHCP, Netzwerkkarten, Routen): Gerät mit DNS und Weboberfläche, das kein Windows, Drucker, NAS oder Repeater ist.
    # Bei mehreren zählt die übliche Adresse: gleiche Endziffer wie ein bekanntes Gateway, .1 oder .254. Sonst lieber keines. Gleiche Regel im Portal: netmap_guess_gateway().
    param([object[]]$Device, [string[]]$Known = @())
    $c = @($Device | Where-Object { $p = @(([string]$_.OpenPorts) -split '\s*,\s*'); $p -contains '53' -and @($p | Where-Object { $_ -in '80', '443' }).Count -and -not @($p | Where-Object { $_ -in '135', '3389', '5985', '9100', '515', '631' }).Count -and
        [string]$_.Type -notmatch '^Windows|Domänencontroller|Drucker|NAS|keine Ping' -and "$($_.Name) $($_.Model)" -notmatch '(?i)repeater' })
    if ($c.Count -eq 1) { return $c[0] }
    foreach ($o in @(@($Known | Where-Object { $_ } | ForEach-Object { ($_ -split '\.')[3] }) + '1', '254' | Select-Object -Unique)) { $m = @($c | Where-Object { ([string]$_.IP -split '\.')[3] -eq $o }); if ($m.Count -eq 1) { return $m[0] } }
    $null
}

function Test-DUDeviceName([string]$Name) {
    # Lesbarer Gerätename: druckbare ASCII-Zeichen (SNMP-Namen enthalten auch Leerzeichen) und deutsche Umlaute
    $Name -cmatch '^[\x20-\x7EÄÖÜäöüß]+$'
}

function Repair-DUScanDevice {
    # Bereinigt Scan-Zeilen vor dem Abgleich mit dem AD: unlesbare Namen, veraltete DNS-Rückwärtseinträge, NAS. Rückgabe: Hinweise als Text.
    param([object[]]$Device, [object[]]$Computer = @())
    $ad = @{}; foreach ($c in @($Computer)) { if ($c) { $ad[([string]$c.Name).ToUpper()] = $true } }
    $isWin = { param($d) [string]$d.Type -like 'Windows*' -or @(([string]$d.OpenPorts) -split '\s*,\s*' | Where-Object { $_ -in '135', '3389', '5985', '5986' }).Count -gt 0 }
    foreach ($d in @($Device)) {
        if ($d.Name -and -not (Test-DUDeviceName ([string]$d.Name))) { "$($d.IP): Der im DNS eingetragene Name ist unlesbar, das Gerät meldet ihn vermutlich selbst so. Bitte am Gerät einen Namen vergeben."; $d.Name = '' }
        if (-not $d.IsGateway -and [string]$d.Type -notlike '*Drucker*' -and "$($d.Vendor) $($d.Model)" -match $script:DUNasRx) { $d.Type = 'NAS' }
    }
    foreach ($g in @($Device | Where-Object { $_.Name -and $ad[(([string]$_.Name) -split '\.')[0].ToUpper()] } | Group-Object { (([string]$_.Name) -split '\.')[0].ToUpper() } | Where-Object Count -gt 1)) {
        $win = @($g.Group | Where-Object { & $isWin $_ }); if (-not $win) { continue }
        foreach ($d in @($g.Group | Where-Object { -not (& $isWin $_) })) { "$($d.IP): Der DNS-Rückwärtseintrag nennt $($g.Name), dieser Computer hat aber die Adresse $($win[0].IP). Bitte den Eintrag prüfen."; $d.Name = '' }
    }
}

function Get-DUSubnetSilentHost {
    # AD-Computer, die laut DNS in einem entfernten Netz stehen, aber nicht antworten: Der Plan zeigt sie grau statt gar nicht.
    param([Parameter(Mandatory)]$Doc, [Parameter(Mandatory)][string]$Network, [object[]]$Device = @())
    $ip = @($Device | ForEach-Object { [string]$_.IP }); $nm = @($Device | ForEach-Object { (([string]$_.Name) -split '\.')[0] } | Where-Object { $_ })
    foreach ($h in @(Get-DUSubnetHost -Doc $Doc -Network $Network)) {
        if ($ip -contains $h.IP -or $nm -contains $h.Name) { continue }
        $ip += $h.IP
        [pscustomobject]@{ IP = $h.IP; Name = $h.Target; Mac = ''; Vendor = ''; Type = "Windows-$(if ($h.Role -eq 'Client') { 'Client' } else { 'Server' }) (laut DNS, keine Ping-Antwort)"; OpenPorts = ''; Services = ''; Network = $Network; IsGateway = $false
                           WebUrl = ''; Model = ''; Serial = ''; Supplies = ''; PageCount = $null; SnmpLocation = '' }
    }
}
