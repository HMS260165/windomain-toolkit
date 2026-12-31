# =============================================================================
# Netzwerk- und Domänen-Dokumentation (ohne RSAT: .NET/ADSI, netsh, WMI; Module nur, wenn vorhanden)
# =============================================================================

function Search-DUAd {
    param([string]$Base, [string]$Filter = '(objectClass=*)', [string[]]$Props = @('name'), [string]$Scope = 'Subtree', [int]$Max = 0)
    $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Base")
    $ds = New-Object System.DirectoryServices.DirectorySearcher($root, $Filter, [string[]]$Props)
    $ds.PageSize = 1000; $ds.SearchScope = $Scope
    if ($Max -gt 0) { $ds.SizeLimit = $Max }
    try {
        foreach ($r in $ds.FindAll()) {
            $h = [ordered]@{}
            foreach ($p in $Props) {
                $v = $r.Properties[$p.ToLower()]
                $h[$p] = if ($null -eq $v -or $v.Count -eq 0) { $null } elseif ($v.Count -gt 1) { @($v) } else { $v[0] }
            }
            [pscustomobject]$h
        }
    }
    finally { $ds.Dispose(); $root.Dispose() }
}
function ConvertFrom-DUFileTime($v) {
    try { $n = [int64]$v; if ($n -gt 0 -and $n -lt [int64]::MaxValue) { return [datetime]::FromFileTime($n) } } catch { }
    $null
}
function Get-DUOuFromDn([string]$Dn) { ($Dn -split '(?<!\\),', 2)[1] }
function Format-DUDn([string]$Dn) {
    # OU=Stations,OU=Computer,DC=contoso,DC=local -> Computer/Stations
    $parts = @($Dn -split '(?<!\\),' | Where-Object { $_ -match '^(OU|CN)=' } | ForEach-Object { $_ -replace '^(OU|CN)=' })
    [array]::Reverse($parts); $parts -join '/'
}

function Get-DUDhcpScopeInfo {
    # Bereiche eines DHCP-Servers: zuerst netsh, dann Modul/WinRM
    param([Parameter(Mandatory)][string]$DhcpServer)
    $srv = if (-not (Test-DUIsLocal $DhcpServer)) { "\\$DhcpServer" } else { '' }
    $out = @(try { & netsh.exe dhcp server $srv show scope 2>&1 | ForEach-Object { [string]$_ } } catch { })
    $sc = @(foreach ($l in $out) {
        if ($l -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*([^-]+?)\s*-\s*(.*?)\s*-\s*(.*)$') {
            [pscustomobject]@{ Scope = $Matches[1]; Mask = $Matches[2]; State = $Matches[3].Trim(); Name = $Matches[4].Trim(); Comment = $Matches[5].Trim() }
        }
    })
    if ($sc) {
        # Standardgateway (Option 3) je Bereich, sonst Serveroption
        $parseOpt3 = { param($lines) $cur = $null
            @(foreach ($l in $lines) {
                if ($l -match '^\s*Option\w*\s*(?:Id|ID|kennung|-ID)?\s*:\s*(\d+)\s*$') { $cur = [int]$Matches[1]; continue }
                if ($cur -eq 3 -and $l -match '=\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$') { $Matches[1] }
            }) }
        $srvGw = @(& $parseOpt3 @(try { & netsh.exe dhcp server $srv show optionvalue 2>&1 | ForEach-Object { [string]$_ } } catch { }))
        foreach ($x in $sc) {
            $gw = @(& $parseOpt3 @(try { & netsh.exe dhcp server $srv scope $x.Scope show optionvalue 2>&1 | ForEach-Object { [string]$_ } } catch { }))
            if (-not $gw) { $gw = $srvGw }
            $x | Add-Member -NotePropertyName Router -NotePropertyValue (($gw | Select-Object -Unique) -join ', ') -Force
        }
        return $sc
    }
    $blk = {
        param($s) Import-Module DhcpServer -ErrorAction Stop
        $p = @{}; if ($s) { $p.ComputerName = $s }
        Get-DhcpServerv4Scope @p | ForEach-Object { $r = @(try { (Get-DhcpServerv4OptionValue @p -ScopeId $_.ScopeId -OptionId 3 -ErrorAction Stop).Value } catch { })
            [pscustomobject]@{ Scope = [string]$_.ScopeId; Mask = [string]$_.SubnetMask; State = [string]$_.State; Name = [string]$_.Name; Comment = "$($_.StartRange) - $($_.EndRange), Lease $($_.LeaseDuration)"; Router = ($r -join ', ') } }
    }
    if (Get-Module -ListAvailable -Name DhcpServer) { try { return @(& $blk $(if ($srv) { $DhcpServer } else { '' })) } catch { } }
    if ($srv) { $r = @(Invoke-DUOnTargets -ComputerName $DhcpServer -ScriptBlock $blk -ArgumentList '')[0]; if ($r.Ok) { return @($r.Data) } }
    @()
}

function ConvertTo-DUPrefix([string]$Mask) { if (-not $Mask) { return 24 }; ((([Net.IPAddress]$Mask).GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2) }) -join '').Replace('0', '').Length }
function ConvertTo-DUNetwork([string]$Cidr) {
    # 192.168.1.17/24 -> @{ Network='192.168.1.0/24'; Base=uint32; Prefix=24 }
    $ip, $pre = $Cidr -split '/'; $pre = if ($pre) { [int]$pre } else { 24 }
    if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $null }
    $b = ([Net.IPAddress]$ip).GetAddressBytes(); [array]::Reverse($b); $v = [BitConverter]::ToUInt32($b, 0)
    $mask = if ($pre -eq 0) { [uint32]0 } else { [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $pre)) }
    $net = [uint32]($v -band $mask); $nb = [BitConverter]::GetBytes($net); [array]::Reverse($nb)
    [pscustomobject]@{ Network = "$(([Net.IPAddress]$nb).ToString())/$pre"; Base = $net; Prefix = $pre }
}
function Test-DUIpInNetwork([string]$Ip, [string]$Network) {
    $n = ConvertTo-DUNetwork $Network; $x = ConvertTo-DUNetwork "$Ip/$($n.Prefix)"
    [bool]($n -and $x -and $n.Base -eq $x.Base)
}

function Get-DUNetworkList {
    <#
    .SYNOPSIS  Alle bekannten IPv4-Netze mit Gateway: eigene Netzwerkkarten, AD-Standorte/Subnetze, DHCP-Bereiche (Option 3 Router)
               und Routen dieses Servers. Grundlage für den Scan mehrerer Netze.
    #>
    [CmdletBinding()]
    param([object[]]$Sites, [object[]]$Dhcp)
    $list = [ordered]@{}
    $add = { param($cidr, $src, $gw)
        $n = ConvertTo-DUNetwork $cidr; if (-not $n -or $n.Prefix -lt 8 -or $n.Prefix -gt 30) { return }
        if ($n.Network -like '127.*' -or $n.Network -like '169.254.*' -or $n.Network -like '224.*') { return }
        if (-not $list.Contains($n.Network)) { $list[$n.Network] = [pscustomobject]@{ Network = $n.Network; Sources = New-Object System.Collections.Generic.List[string]; Gateways = New-Object System.Collections.Generic.List[string] } }
        $e = $list[$n.Network]; if ($src -and -not $e.Sources.Contains($src)) { $e.Sources.Add($src) }
        foreach ($g in @($gw -split '\s*,\s*' | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -ne '0.0.0.0' })) { if (-not $e.Gateways.Contains($g)) { $e.Gateways.Add($g) } } }
    # 1) eigene Netzwerkkarten
    foreach ($a in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)) {
        $ips = @($a.IPAddress); $masks = @($a.IPSubnet)
        for ($i = 0; $i -lt $ips.Count; $i++) {
            if ($ips[$i] -notmatch '^\d+\.') { continue }
            $gw = @($a.DefaultIPGateway | Where-Object { $_ -match '^\d+\.' -and (Test-DUIpInNetwork $_ "$($ips[$i])/$(ConvertTo-DUPrefix $masks[$i])") })
            & $add "$($ips[$i])/$(ConvertTo-DUPrefix $masks[$i])" 'Netzwerkkarte' ($gw -join ',')
        }
    }
    # 2) AD-Standorte
    foreach ($st in @($Sites)) { foreach ($sn in @(([string]$st.Subnets) -split '\s*,\s*' | Where-Object { $_ -match '^\d' })) { & $add $sn "AD-Standort $($st.Name)" '' } }
    # 3) DHCP-Bereiche (Router = Option 3)
    foreach ($ds in @($Dhcp)) { foreach ($sc in @($ds.Scopes)) { & $add "$($sc.Scope)/$(ConvertTo-DUPrefix $sc.Mask)" "DHCP $((([string]$ds.Server) -split '\.')[0])" ([string]$sc.Router) } }
    # 4) Routen (nur Netzrouten mit Next-Hop, keine Standardroute)
    $routes = @()
    if (Get-Command Get-NetRoute -ErrorAction SilentlyContinue) {
        $routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Dest = $_.DestinationPrefix; Hop = [string]$_.NextHop } })
    }
    else {
        foreach ($l in @(try { & route.exe print -4 2>$null } catch { })) { if ($l -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+') { $routes += [pscustomobject]@{ Dest = "$($Matches[1])/$(ConvertTo-DUPrefix $Matches[2])"; Hop = $Matches[3] } } }
    }
    foreach ($r in $routes) {
        if ($r.Dest -eq '0.0.0.0/0' -or $r.Dest -like '*/32' -or $r.Hop -eq '0.0.0.0' -or $r.Hop -notmatch '^\d') { continue }
        & $add $r.Dest 'Route' $r.Hop
    }
    @($list.Values | ForEach-Object { [pscustomobject]@{ Network = $_.Network; Source = ($_.Sources -join '; '); Gateway = ($_.Gateways -join ', ') } })
}

# ---------------------------------------------------------------------------
# SNMP (v2c, nur lesen) ohne Zusatzsoftware: Drucker/Switches/Router - Name, Modell, Seriennummer, Toner
# ---------------------------------------------------------------------------
function ConvertTo-DUBerLength([int]$n) {
    if ($n -lt 128) { return , [byte[]]@($n) }
    if ($n -lt 256) { return , [byte[]]@(0x81, $n) }
    , [byte[]]@(0x82, [byte]($n -shr 8), [byte]($n -band 0xFF))
}
function ConvertTo-DUBerTlv([byte]$Tag, [byte[]]$Value) { if ($null -eq $Value) { $Value = [byte[]]@() }; , [byte[]](@($Tag) + (ConvertTo-DUBerLength $Value.Length) + $Value) }
function ConvertTo-DUBerInt([int]$v) {
    $b = [BitConverter]::GetBytes($v); [array]::Reverse($b)
    $i = 0; while ($i -lt 3 -and (($b[$i] -eq 0 -and $b[$i + 1] -lt 0x80) -or ($b[$i] -eq 0xFF -and $b[$i + 1] -ge 0x80))) { $i++ }
    ConvertTo-DUBerTlv 0x02 ([byte[]]$b[$i..3])
}
function ConvertTo-DUBerOid([string]$Oid) {
    $p = @($Oid.Trim('.') -split '\.' | ForEach-Object { [uint32]$_ })
    $out = New-Object System.Collections.Generic.List[byte]
    $out.Add([byte](40 * $p[0] + $p[1]))
    foreach ($x in $p[2..($p.Count - 1)]) {
        $stack = New-Object System.Collections.Generic.List[byte]
        $x = [int64]$x; $stack.Insert(0, [byte]($x % 128)); $x = [int64][math]::Floor($x / 128)
        while ($x -gt 0) { $stack.Insert(0, [byte](($x % 128) + 128)); $x = [int64][math]::Floor($x / 128) }
        $out.AddRange($stack)
    }
    ConvertTo-DUBerTlv 0x06 $out.ToArray()
}
function Read-DUBer([byte[]]$Data, [int]$Pos) {
    # liefert @{ Tag; Start; Len; Next }
    $tag = $Data[$Pos]; $l = [int]$Data[$Pos + 1]; $o = $Pos + 2
    if ($l -band 0x80) { $nb = $l -band 0x7F; $l = 0; for ($k = 0; $k -lt $nb; $k++) { $l = ($l -shl 8) + $Data[$o + $k] }; $o += $nb }
    @{ Tag = $tag; Start = $o; Len = $l; Next = $o + $l }
}
function ConvertFrom-DUBerOid([byte[]]$Data, [int]$Start, [int]$Len) {
    $r = @([math]::Floor($Data[$Start] / 40), ($Data[$Start] % 40)); $v = [decimal]0
    for ($k = $Start + 1; $k -lt $Start + $Len; $k++) { $v = $v * 128 + ($Data[$k] -band 0x7F); if (-not ($Data[$k] -band 0x80)) { $r += $v; $v = [decimal]0 } }
    ($r -join '.')
}
function Get-DUSnmp {
    <#
    .SYNOPSIS  SNMP-v2c-Abfrage (GET) einzelner OIDs. Rückgabe: Hashtable OID -> Wert (fehlende OIDs fehlen).
    .EXAMPLE   Get-DUSnmp -IP 192.168.1.9 -Oid 1.3.6.1.2.1.1.1.0, 1.3.6.1.2.1.1.5.0
    #>
    param([Parameter(Mandatory)][string]$IP, [Parameter(Mandatory)][string[]]$Oid, [string]$Community = 'public', [int]$Port = 161, [int]$TimeoutMs = 1500)
    $vbs = New-Object System.Collections.Generic.List[byte]
    foreach ($o in $Oid) { $vbs.AddRange([byte[]](ConvertTo-DUBerTlv 0x30 ([byte[]]((ConvertTo-DUBerOid $o) + [byte[]]@(0x05, 0x00))))) }
    $rid = Get-Random -Minimum 1 -Maximum 2000000000
    $pdu = ConvertTo-DUBerTlv 0xA0 ([byte[]]((ConvertTo-DUBerInt $rid) + (ConvertTo-DUBerInt 0) + (ConvertTo-DUBerInt 0) + (ConvertTo-DUBerTlv 0x30 $vbs.ToArray())))
    $msg = ConvertTo-DUBerTlv 0x30 ([byte[]]((ConvertTo-DUBerInt 1) + (ConvertTo-DUBerTlv 0x04 ([Text.Encoding]::ASCII.GetBytes($Community))) + $pdu))
    $u = New-Object System.Net.Sockets.UdpClient
    $res = @{}
    try {
        $u.Client.ReceiveTimeout = $TimeoutMs
        [void]$u.Send($msg, $msg.Length, $IP, $Port)
        $ep = New-Object System.Net.IPEndPoint ([Net.IPAddress]::Any, 0)
        $d = $u.Receive([ref]$ep)
        $m = Read-DUBer $d 0; $p = Read-DUBer $d $m.Start           # version
        $p = Read-DUBer $d $p.Next                                   # community
        $pd = Read-DUBer $d $p.Next                                  # Response-PDU (0xA2)
        $p = Read-DUBer $d $pd.Start; $p = Read-DUBer $d $p.Next; $p = Read-DUBer $d $p.Next   # reqid, error, index
        $list = Read-DUBer $d $p.Next
        $pos = $list.Start
        while ($pos -lt $list.Next) {
            $vb = Read-DUBer $d $pos
            $oi = Read-DUBer $d $vb.Start; $va = Read-DUBer $d $oi.Next
            $key = ConvertFrom-DUBerOid $d $oi.Start $oi.Len
            $bytes = if ($va.Len) { [byte[]]$d[$va.Start..($va.Start + $va.Len - 1)] } else { [byte[]]@() }
            $val = switch ($va.Tag) {
                0x04 { if (@($bytes | Where-Object { ($_ -lt 32 -or $_ -gt 126) -and $_ -notin 9, 10, 13 }).Count -and $bytes.Length -eq 6) { ($bytes | ForEach-Object { $_.ToString('X2') }) -join '-' } else { ([Text.Encoding]::UTF8.GetString($bytes)).Trim([char]0).Trim() } }
                { $_ -in 0x02, 0x41, 0x42, 0x43, 0x46 } { $n = [decimal]0; foreach ($b in $bytes) { $n = $n * 256 + $b }; if ($va.Tag -eq 0x02 -and $bytes.Length -and $bytes[0] -ge 0x80) { $n -= [decimal][math]::Pow(2, 8 * $bytes.Length) }; if ($n -ge [int64]::MinValue -and $n -le [int64]::MaxValue) { [int64]$n } else { $n } }
                0x06 { ConvertFrom-DUBerOid $d $va.Start $va.Len }
                0x40 { ($bytes | ForEach-Object { [string]$_ }) -join '.' }
                default { $null }   # NULL, noSuchObject/Instance
            }
            if ($null -ne $val) { $res[$key] = $val }
            $pos = $vb.Next
        }
    }
    catch { Write-Verbose "SNMP $IP : $($_.Exception.Message)" }
    finally { $u.Close() }
    $res
}
function Get-DUSnmpDevice {
    <#
    .SYNOPSIS  Liest per SNMP Name, Beschreibung/Modell, Standort, Laufzeit, Seriennummer und bei Druckern Seitenzähler und Verbrauchsmaterial (Toner %).
    #>
    param([Parameter(Mandatory)][string]$IP, [string]$Community = 'public', [int]$TimeoutMs = 1200, [int]$Port = 161)
    $b = Get-DUSnmp -IP $IP -Port $Port -Community $Community -TimeoutMs $TimeoutMs -Oid '1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.5.0', '1.3.6.1.2.1.1.6.0', '1.3.6.1.2.1.1.3.0', '1.3.6.1.2.1.25.3.2.1.3.1', '1.3.6.1.2.1.43.5.1.1.17.1', '1.3.6.1.2.1.43.10.2.1.4.1.1'
    if (-not $b.Count) { return $null }
    $o = [ordered]@{ SnmpName = [string]$b['1.3.6.1.2.1.1.5.0']; SnmpDescr = ([string]$b['1.3.6.1.2.1.1.1.0'] -replace '\s+', ' '); SnmpLocation = [string]$b['1.3.6.1.2.1.1.6.0']
                     Model = [string]$b['1.3.6.1.2.1.25.3.2.1.3.1']; Serial = [string]$b['1.3.6.1.2.1.43.5.1.1.17.1']; PageCount = $b['1.3.6.1.2.1.43.10.2.1.4.1.1']
                     UptimeDays = $(if ($b['1.3.6.1.2.1.1.3.0']) { [math]::Round($b['1.3.6.1.2.1.1.3.0'] / 8640000, 1) }); Supplies = '' }
    if ($o.Serial -or $null -ne $o.PageCount) {
        # Drucker: bis zu 8 Verbrauchsmaterialien (Printer-MIB prtMarkerSupplies)
        $oids = foreach ($i in 1..8) { "1.3.6.1.2.1.43.11.1.1.6.1.$i"; "1.3.6.1.2.1.43.11.1.1.8.1.$i"; "1.3.6.1.2.1.43.11.1.1.9.1.$i" }
        $s = Get-DUSnmp -IP $IP -Port $Port -Community $Community -TimeoutMs $TimeoutMs -Oid $oids
        $o.Supplies = (@(foreach ($i in 1..8) {
            $n = $s["1.3.6.1.2.1.43.11.1.1.6.1.$i"]; if (-not $n) { continue }
            $max = [double]$s["1.3.6.1.2.1.43.11.1.1.8.1.$i"]; $lvl = [double]$s["1.3.6.1.2.1.43.11.1.1.9.1.$i"]
            $pct = if ($max -gt 0 -and $lvl -ge 0) { "$([int](100 * $lvl / $max)) %" } elseif ($lvl -eq -3) { 'vorhanden' } elseif ($lvl -eq -2) { 'unbekannt' } else { '?' }
            "$(([string]$n) -replace '\s+', ' '): $pct"
        }) -join '; ')
    }
    [pscustomobject]$o
}

# ---------------------------------------------------------------------------
# MAC-Hersteller (IEEE-OUI-Liste, einmal laden: Update-DUOuiList)
# ---------------------------------------------------------------------------
function Update-DUOuiList {
    <#
    .SYNOPSIS  Lädt die Hersteller-Liste der MAC-Adressen (IEEE OUI) in den Cache (Cache\oui.csv). Danach zeigt der Netzwerkscan den Hersteller.
    #>
    [CmdletBinding()]
    param([string]$ConfigPath, [hashtable]$Config, [string]$Url = 'https://standards-oui.ieee.org/oui/oui.csv')
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $f = Join-Path (Get-DUVulnCacheDir $cfg) 'oui.csv'
    New-Item -ItemType Directory -Path (Split-Path $f) -Force | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $tmp = "$f.tmp"
    Invoke-WebRequest -Uri $Url -OutFile $tmp -UseBasicParsing -UserAgent 'DomainUpdate' -ErrorAction Stop
    $n = @(Import-Csv $tmp).Count
    if ($n -lt 1000) { Remove-Item $tmp -Force; throw "OUI-Liste unvollständig ($n Einträge)." }
    Move-Item $tmp $f -Force
    $script:DUOui = $null
    Write-DULog "MAC-Herstellerliste geladen: $n Einträge ($f)" 'OK'
    Get-Item $f
}
function Get-DUMacVendor {
    param([string]$Mac, [hashtable]$Config)
    if (-not $Mac) { return '' }
    $hex = ($Mac -replace '[^0-9A-Fa-f]').ToUpper()
    if ($hex.Length -lt 6) { return '' }
    if ([Convert]::ToInt32($hex.Substring(1, 1), 16) -band 2) { return '(zufällige/private MAC)' }
    if ($null -eq $script:DUOui) {
        $script:DUOui = @{}
        try {
            $cfg = if ($Config) { $Config } else { Import-DUConfig }
            $f = Join-Path (Get-DUVulnCacheDir $cfg) 'oui.csv'
            if (Test-Path $f) { foreach ($r in Import-Csv $f) { $script:DUOui[[string]$r.Assignment] = [string]$r.'Organization Name' } }
        } catch { }
    }
    [string]$script:DUOui[$hex.Substring(0, 6)]
}
function Get-DUServiceNames([string]$OpenPorts) {
    $names = @{ 21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 25 = 'SMTP'; 53 = 'DNS'; 80 = 'HTTP'; 135 = 'RPC'; 443 = 'HTTPS'; 445 = 'SMB/Dateifreigabe'; 515 = 'LPD-Druck'
                631 = 'IPP-Druck'; 1433 = 'SQL Server'; 3306 = 'MySQL'; 3389 = 'Remotedesktop'; 5900 = 'VNC'; 5985 = 'WinRM'; 5986 = 'WinRM-HTTPS'; 8000 = 'HTTP-alt'
                8080 = 'HTTP-alt'; 8443 = 'HTTPS-alt'; 4443 = 'HTTPS-alt'; 10443 = 'HTTPS-alt'; 9100 = 'RAW-Druck' }
    (@(([string]$OpenPorts) -split '\s*,\s*' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { $n = $names[[int]$_]; if ($n) { $n } else { "Port $_" } }) | Select-Object -Unique) -join ', '
}

function Get-DUWebUrl {
    <#
    .SYNOPSIS  Adressen der Weboberfläche(n) eines Geräts aus seinen offenen Ports (https zuerst).
    .EXAMPLE   Get-DUWebUrl -IP 192.168.1.1 -OpenPorts '80, 443'
    #>
    param([Parameter(Mandatory)][string]$IP, [string]$OpenPorts, [string]$Name)
    $p = @(([string]$OpenPorts) -split '\s*,\s*' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ })
    $h = if ($IP) { $IP } else { $Name }
    $map = @(@(443, "https://$h/"), @(8443, "https://${h}:8443/"), @(4443, "https://${h}:4443/"), @(10443, "https://${h}:10443/"), @(80, "http://$h/"), @(8080, "http://${h}:8080/"), @(8000, "http://${h}:8000/"))
    @(foreach ($m in $map) { if ($p -contains $m[0]) { $m[1] } })
}

function Invoke-DUNetworkScan {
    <#
    .SYNOPSIS  Netzwerkscan: Ping-Sweep, Name (DNS), MAC (ARP), offene Standard-Ports und Gerätetyp. Ohne Zusatzsoftware.
               Standard: alle IPv4-Netze dieses Servers (bis /22). Nur Lesen, keine Anmeldung an Geräten.
    .EXAMPLE   Invoke-DUNetworkScan -Subnet 192.168.1.0/24 | Format-Table
    #>
    [CmdletBinding()]
    param([string[]]$Subnet, [string[]]$Gateway, [int[]]$Ports = @(21, 22, 23, 25, 53, 80, 135, 443, 445, 515, 631, 1433, 3306, 3389, 5900, 5985, 5986, 8000, 8080, 8443, 4443, 9100, 10443),
          [int]$TimeoutMs = 800, [switch]$NoSnmp, [string]$SnmpCommunity = 'public', [hashtable]$Config)
    if (-not $Gateway) { $Gateway = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue | ForEach-Object { @($_.DefaultIPGateway) } | Where-Object { $_ -match '^\d+\.' }) }
    $Gateway = @($Gateway | Where-Object { $_ } | Sort-Object -Unique)
    $nets = @()
    if ($Subnet) { $nets = $Subnet }
    else {
        foreach ($n in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)) {
            $ips = @($n.IPAddress); $masks = @($n.IPSubnet)
            for ($i = 0; $i -lt $ips.Count; $i++) {
                if ($ips[$i] -notmatch '^\d+\.' -or $ips[$i] -like '169.254.*') { continue }
                $pre = ((([Net.IPAddress]$masks[$i]).GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2) }) -join '').Replace('0', '').Length
                $nets += "$($ips[$i])/$pre"
            }
        }
    }
    $hosts = New-Object System.Collections.Generic.List[string]
    $netInfo = @()
    foreach ($s in ($nets | Sort-Object -Unique)) {
        $ip, $pre = $s -split '/'; $pre = if ($pre) { [int]$pre } else { 24 }
        if ($pre -lt 22) { Write-DULog "Netzwerkscan: $s ist größer als /22 - scanne nur das /24 um $ip." 'WARN'; $pre = 24 }
        $b = ([Net.IPAddress]$ip).GetAddressBytes(); [array]::Reverse($b); $v = [BitConverter]::ToUInt32($b, 0)
        $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $pre)); $net = $v -band $mask; $cnt = [math]::Pow(2, 32 - $pre)
        $nb = [BitConverter]::GetBytes([uint32]$net); [array]::Reverse($nb)
        $netInfo += [pscustomobject]@{ Network = "$(([Net.IPAddress]$nb).ToString())/$pre"; Hosts = [int]$cnt - 2 }
        for ($k = 1; $k -lt $cnt - 1; $k++) {
            $x = [BitConverter]::GetBytes([uint32]($net + $k)); [array]::Reverse($x); $hosts.Add(([Net.IPAddress]$x).ToString())
        }
    }
    foreach ($g in $Gateway) { $hosts.Add($g) }   # Gateways immer prüfen, auch außerhalb der Netze
    $hosts = @($hosts | Sort-Object -Unique)
    Write-DULog "Netzwerkscan: $($hosts.Count) Adressen in $(@($netInfo.Network) -join ', ') ..."
    # Ping-Sweep in Blöcken (async)
    $alive = New-Object System.Collections.Generic.List[string]
    for ($o = 0; $o -lt $hosts.Count; $o += 256) {
        $chunk = $hosts[$o..([math]::Min($o + 255, $hosts.Count - 1))]
        $jobs = foreach ($h in $chunk) { $p = New-Object Net.NetworkInformation.Ping; [pscustomobject]@{ IP = $h; P = $p; T = $p.SendPingAsync($h, $TimeoutMs) } }
        foreach ($j in $jobs) { try { if ($j.T.Wait($TimeoutMs + 1500) -and $j.T.Result.Status -eq 'Success') { $alive.Add($j.IP) } } catch { }; $j.P.Dispose() }
    }
    # Port-Check auch ohne Ping-Antwort für Geräte mit Ping-Sperre? -> nur für antwortende (schneller)
    $arp = @{}
    if (Get-Command Get-NetNeighbor -ErrorAction SilentlyContinue) {
        foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue)) { if ($n.LinkLayerAddress -and $n.LinkLayerAddress -ne '00-00-00-00-00-00') { $arp[[string]$n.IPAddress] = [string]$n.LinkLayerAddress } }
    }
    else { foreach ($l in @(try { & arp.exe -a 2>$null } catch { })) { if ($l -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+((?:[0-9a-f]{2}-){5}[0-9a-f]{2})') { $arp[$Matches[1]] = $Matches[2].ToUpper() } } }
    $own = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue | ForEach-Object { $m = $_.MACAddress; @($_.IPAddress) | ForEach-Object { [pscustomobject]@{ IP = $_; Mac = $m } } })
    foreach ($ip in $alive) {
        $name = ''
        try { $name = [Net.Dns]::GetHostEntry($ip).HostName } catch { }
        $open = @()
        $tc = foreach ($pt in $Ports) { $c = New-Object Net.Sockets.TcpClient; [pscustomobject]@{ Port = $pt; C = $c; T = $c.ConnectAsync($ip, $pt) } }
        foreach ($t in $tc) { try { if ($t.T.Wait(400) -and $t.C.Connected) { $open += $t.Port } } catch { }; $t.C.Close() }
        $mac = if ($arp[$ip]) { $arp[$ip] } else { [string](@($own | Where-Object IP -eq $ip)[0].Mac -replace ':', '-') }
        $isGw = $Gateway -contains $ip
        $type = if ($isGw) { 'Gateway/Router' }
                elseif ($open -contains 9100 -or $open -contains 515 -or $open -contains 631) { 'Drucker' }
                elseif ($open -contains 53 -and $open -contains 445 -and $open -contains 135) { 'Windows-Server (DNS/DC?)' }
                elseif ($open -contains 3389 -and $open -contains 445) { 'Windows (RDP)' }
                # Dateifreigabe ohne RPC/WinRM, dafür SSH oder Weboberfläche: NAS oder Linux, kein Windows
                elseif ($open -contains 445 -and -not @($open | Where-Object { $_ -in 135, 5985, 5986 }).Count -and @($open | Where-Object { $_ -in 22, 80, 443, 8080, 8443 }).Count) { 'Gerät mit Dateifreigabe (NAS/Linux)' }
                elseif ($open -contains 445 -or $open -contains 135) { 'Windows' }
                elseif ($open -contains 22 -and ($open -contains 80 -or $open -contains 443)) { 'Netzwerkgerät/Linux mit Weboberfläche' }
                elseif ($open -contains 22) { 'Linux/Netzwerkgerät (SSH)' }
                elseif (@($open | Where-Object { $_ -in 80, 443, 8080, 8443, 8000, 4443, 10443 }).Count) { 'Gerät mit Weboberfläche' }
                else { 'unbekannt (antwortet auf Ping)' }
        $nw = @($netInfo | Where-Object { Test-DUIpInNetwork $ip $_.Network } | ForEach-Object Network)[0]
        # SNMP nur bei Geräten, die nicht nach Windows aussehen (Drucker, Netzwerkgeräte, Gateways, unbekannte)
        $sn = $null
        if (-not $NoSnmp -and ($isGw -or $type -notlike 'Windows*')) { try { $sn = Get-DUSnmpDevice -IP $ip -Community $SnmpCommunity -TimeoutMs 700 } catch { } }
        if ($sn) {
            if ($sn.Serial -or $null -ne $sn.PageCount -or $sn.Supplies) { if (-not $isGw) { $type = 'Drucker' } }
            elseif (-not $isGw -and $sn.SnmpDescr -match '(?i)switch|procurve|catalyst|aruba|unifi|netgear|tp-link|zyxel|mikrotik|router|firewall|fortigate|sophos|lancom|draytek|fritz') { $type = 'Netzwerkgerät (Switch/Router/Firewall)' }
            elseif (-not $isGw -and $sn.SnmpDescr -match '(?i)synology|qnap|nas') { $type = 'NAS' }
            elseif (-not $isGw -and $sn.SnmpDescr -match '(?i)linux') { $type = 'Linux-Gerät' }
        }
        [pscustomobject]@{ IP = $ip; Name = $(if (-not $name -and $sn.SnmpName) { $sn.SnmpName } else { $name }); Mac = $mac; Vendor = (Get-DUMacVendor -Mac $mac -Config $Config); Type = $type
                           OpenPorts = ($open -join ', '); Services = (Get-DUServiceNames ($open -join ',')); Network = [string]$nw; IsGateway = $isGw
                           WebUrl = ((Get-DUWebUrl -IP $ip -OpenPorts ($open -join ',')) -join ' ')
                           Model = $(if ($sn) { if ($sn.Model) { $sn.Model } else { ($sn.SnmpDescr -split ',')[0] } } else { '' }); Serial = $(if ($sn) { $sn.Serial } else { '' })
                           Supplies = $(if ($sn) { $sn.Supplies } else { '' }); PageCount = $(if ($sn) { $sn.PageCount } else { $null }); SnmpLocation = $(if ($sn) { $sn.SnmpLocation } else { '' }) }
    }
    # Gateways ohne Ping-Antwort trotzdem aufführen
    foreach ($g in @($Gateway | Where-Object { $alive -notcontains $_ })) {
        $nw = @($netInfo | Where-Object { Test-DUIpInNetwork $g $_.Network } | ForEach-Object Network)[0]
        [pscustomobject]@{ IP = $g; Name = $(try { [Net.Dns]::GetHostEntry($g).HostName } catch { '' }); Mac = [string]$arp[$g]; Type = 'Gateway/Router (keine Ping-Antwort)'; OpenPorts = ''; Network = [string]$nw; IsGateway = $true; WebUrl = ''; Vendor = (Get-DUMacVendor -Mac ([string]$arp[$g]) -Config $Config); Services = ''; Model = ''; Serial = ''; Supplies = ''; PageCount = $null; SnmpLocation = '' }
    }
}

function Get-DUDomainDoc {
    <#
    .SYNOPSIS  Sammelt die Domänen- und Netzwerkdokumentation: Gesamtstruktur, Domäne, DCs, FSMO-Rollen, Standorte/Subnetze,
               Vertrauensstellungen, Kennwortrichtlinie, OU-Struktur, Benutzer, Gruppen (inkl. privilegierte Mitglieder), Computer,
               GPOs mit Verknüpfungen, DHCP, DNS, Zertifizierungsstellen + Vorlagen, Netzwerkscan.
               Kommt ohne RSAT aus (.NET/ADSI, netsh, WMI). Ergebnis wird unter Cache\Domain\domain.json gespeichert.
    .PARAMETER NoNetworkScan  Netzwerkscan auslassen (schneller).
    .PARAMETER Subnet  Nur diese Netze scannen (z. B. 192.168.1.0/24). Ohne Angabe: alle bekannten Netze aus Netzwerkkarten,
                       AD-Standorten, DHCP-Bereichen und Routen. Netze ohne eigene Netzwerkkarte scannt ein verwalteter Computer aus diesem Netz
                       (Config Network.SubnetScan, SubnetWorker), sonst dieser Server über den Router.
    .PARAMETER LocalNetworksOnly  Nur die Netze der eigenen Netzwerkkarten scannen.
    .PARAMETER Cached  Nur den gespeicherten Stand lesen.
    .PARAMETER NetworkOnly  Nur Netze, Gateways und Netzwerkscan - ohne Active Directory (Einzelplatz/Arbeitsgruppe).
                            Im Lokal-Update-Tool immer so; Standard dort: nur die Netze der eigenen Netzwerkkarten.
    #>
    [CmdletBinding()]
    param([switch]$NoNetworkScan, [string[]]$Subnet, [switch]$LocalNetworksOnly, [switch]$Cached, [switch]$NetworkOnly, [string]$ConfigPath, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $dir = Join-Path (Get-DUVulnCacheDir $cfg) 'Domain'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $file = Join-Path $dir 'domain.json'
    $netOnly = [bool]$NetworkOnly -or (Test-DULokal)
    if ($Cached) { if (Test-Path $file) { return (Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json) } else { throw $(if ($netOnly) { 'Noch kein Netzwerkscan.' } else { 'Noch keine Domänen-Dokumentation erfasst.' }) } }

    $d = [ordered]@{ Collected = (Get-Date).ToString('s'); CollectedBy = "$env:USERDOMAIN\$env:USERNAME auf $env:COMPUTERNAME" }
    $warn = New-Object System.Collections.Generic.List[string]
    $sec = { param([string]$Name, [scriptblock]$Body) Write-DULog "Doku: $Name ..."; try { & $Body } catch { $warn.Add("${Name}: $($_.Exception.Message)"); Write-DULog "Doku: $Name übersprungen - $($_.Exception.Message)" 'WARN' } }
    $dse = $null; $dn = ''; $conf = ''
    if ($netOnly) {
        # Einzelplatz/Arbeitsgruppe: kein AD - nur dieser Computer und das Netz drumherum
        if (-not $Subnet -and -not $PSBoundParameters.ContainsKey('LocalNetworksOnly')) { $LocalNetworksOnly = [switch]$true }
        $cs = try { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch { $null }
        $pc = [Environment]::MachineName
        $grp = if ($cs -and $cs.PartOfDomain) { "Domäne $($cs.Domain)" } elseif ($cs -and $cs.Workgroup) { "Arbeitsgruppe $($cs.Workgroup)" } else { '' }
        $d.Domain = [ordered]@{ Name = $(if ($grp) { "$grp ($pc)" } else { $pc }); DN = ''; NetBIOS = $pc }
        $d.NetworkOnly = $true
        $d.Computers = @(); $d.Users = @(); $d.Groups = @(); $d.OUs = @(); $d.Gpos = @(); $d.DomainControllers = @()
    }
    else {
    & $sec 'Domäne/Gesamtstruktur' {
        $dse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
        $script:ddDn = [string]$dse.Properties['defaultNamingContext'][0]; $script:ddConf = [string]$dse.Properties['configurationNamingContext'][0]
        $f = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
        $dm = [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
        $d.Forest = [ordered]@{ Name = $f.Name; ForestMode = [string]$f.ForestMode; Domains = @($f.Domains | ForEach-Object Name); SchemaMaster = [string]$f.SchemaRoleOwner.Name; NamingMaster = [string]$f.NamingRoleOwner.Name
                                GlobalCatalogs = @($f.GlobalCatalogs | ForEach-Object Name) }
        $d.Domain = [ordered]@{ Name = $dm.Name; DN = $script:ddDn; NetBIOS = $env:USERDOMAIN; DomainMode = [string]$dm.DomainMode; PdcEmulator = [string]$dm.PdcRoleOwner.Name
                                RidMaster = [string]$dm.RidRoleOwner.Name; InfrastructureMaster = [string]$dm.InfrastructureRoleOwner.Name }
        $d.DomainControllers = @($dm.DomainControllers | ForEach-Object {
            $roles = @($_.Roles | ForEach-Object { [string]$_ })
            [pscustomobject]@{ Name = $_.Name; IP = [string]$_.IPAddress; Site = $_.SiteName; OS = $_.OSVersion; GlobalCatalog = [bool]($d.Forest.GlobalCatalogs -contains $_.Name); FSMO = ($roles -join ', ') } })
        $d.Sites = @($f.Sites | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Subnets = (@($_.Subnets | ForEach-Object Name) -join ', '); Servers = (@($_.Servers | ForEach-Object Name) -join ', ') } })
        $d.Trusts = @(try { $dm.GetAllTrustRelationships() | ForEach-Object { [pscustomobject]@{ Partner = $_.TargetName; Direction = [string]$_.TrustDirection; Type = [string]$_.TrustType } } } catch { })
    }
    $dn = $script:ddDn; $conf = $script:ddConf
    if (-not $dn) { throw "Kein Active Directory erreichbar ($($warn -join '; ')). Der Rechner muss Mitglied der Domäne sein und ein DC erreichbar." }
    & $sec 'Kennwortrichtlinie' {
        $r = @(Search-DUAd -Base $dn -Scope Base -Props 'minPwdLength', 'maxPwdAge', 'minPwdAge', 'pwdHistoryLength', 'lockoutThreshold', 'lockoutDuration', 'pwdProperties', 'ms-DS-MachineAccountQuota')[0]
        $days = { param($v) try { [math]::Round([math]::Abs([int64]$v) / 864000000000, 0) } catch { '' } }
        $d.PasswordPolicy = [ordered]@{ MinLength = $r.minPwdLength; MaxAgeDays = & $days $r.maxPwdAge; MinAgeDays = & $days $r.minPwdAge; History = $r.pwdHistoryLength
                                        LockoutThreshold = $r.lockoutThreshold; LockoutMinutes = $(try { [math]::Abs([int64]$r.lockoutDuration) / 600000000 } catch { '' })
                                        Complexity = [bool]([int]$r.pwdProperties -band 1); MachineAccountQuota = $r.'ms-DS-MachineAccountQuota' }
        $d.FineGrainedPolicies = @(Search-DUAd -Base "CN=Password Settings Container,CN=System,$dn" -Filter '(objectClass=msDS-PasswordSettings)' -Props 'name', 'msDS-PasswordSettingsPrecedence', 'msDS-MinimumPasswordLength', 'msDS-PSOAppliesTo' |
            ForEach-Object { [pscustomobject]@{ Name = $_.name; Precedence = $_.'msDS-PasswordSettingsPrecedence'; MinLength = $_.'msDS-MinimumPasswordLength'; AppliesTo = (@($_.'msDS-PSOAppliesTo' | ForEach-Object { Format-DUDn $_ }) -join '; ') } })
    }
    & $sec 'GPOs' {
        $script:ddGpo = @{}
        $d.Gpos = @(Search-DUAd -Base "CN=Policies,CN=System,$dn" -Filter '(objectClass=groupPolicyContainer)' -Props 'displayName', 'name', 'whenChanged', 'whenCreated', 'flags', 'gPCFileSysPath' | ForEach-Object {
            $script:ddGpo[([string]$_.name).ToUpper()] = [string]$_.displayName
            [pscustomobject]@{ Name = $_.displayName; Guid = $_.name; Created = $(if ($_.whenCreated) { ([datetime]$_.whenCreated).ToString('yyyy-MM-dd') }); Changed = $(if ($_.whenChanged) { ([datetime]$_.whenChanged).ToString('yyyy-MM-dd') })
                               Status = switch ([int]$_.flags) { 0 { 'aktiv' } 1 { 'Benutzerteil aus' } 2 { 'Computerteil aus' } 3 { 'deaktiviert' } default { [string]$_.flags } }; LinkedTo = '' } } | Sort-Object Name)
    }
    & $sec 'OUs' {
        $links = @{}
        $ous = @(Search-DUAd -Base $dn -Filter '(|(objectClass=organizationalUnit)(objectClass=domainDNS))' -Props 'distinguishedName', 'name', 'description', 'gPLink', 'gPOptions')
        $d.OUs = @(foreach ($o in $ous) {
            $g = @([regex]::Matches([string]$o.gPLink, '\[LDAP://cn=(\{[^}]+\}),[^;]+;(\d)\]', 'IgnoreCase') | ForEach-Object {
                $n = $script:ddGpo[$_.Groups[1].Value.ToUpper()]; if (-not $n) { $n = $_.Groups[1].Value }
                $st = switch ($_.Groups[2].Value) { '1' { ' (Link aus)' } '2' { ' (erzwungen)' } '3' { ' (aus, erzwungen)' } default { '' } }
                $lp = if (([string]$o.distinguishedName) -eq $dn) { "($($d.Domain.Name))" } else { Format-DUDn $o.distinguishedName }
                if (-not $links.ContainsKey($n)) { $links[$n] = @() }; $links[$n] += "$lp$st"; "$n$st" })
            $isRoot = ([string]$o.distinguishedName) -eq $dn
            [pscustomobject]@{ DN = $o.distinguishedName; Path = $(if ($isRoot) { "($($d.Domain.Name))" } else { Format-DUDn $o.distinguishedName }); Name = $o.name
                               Depth = $(if ($isRoot) { 0 } else { @(([string]$o.distinguishedName) -split '(?<!\\),' | Where-Object { $_ -like 'OU=*' }).Count })
                               Description = $o.description; Gpos = ($g -join '; '); BlockInheritance = ([int]$o.gPOptions -eq 1); Users = 0; Computers = 0 }
        })
        foreach ($g in @($d.Gpos)) { $g.LinkedTo = (@($links[$g.Name] | Where-Object { $_ }) -join '; '); if (-not $g.LinkedTo) { $g.LinkedTo = '(nicht verknüpft)' } }
    }
    & $sec 'Benutzer' {
        $now = Get-Date
        $d.Users = @(Search-DUAd -Base $dn -Filter '(&(objectCategory=person)(objectClass=user))' -Props 'sAMAccountName', 'displayName', 'userPrincipalName', 'mail', 'title', 'department', 'userAccountControl', 'lastLogonTimestamp', 'pwdLastSet', 'whenCreated', 'distinguishedName', 'description' | ForEach-Object {
            $uac = [int]$_.userAccountControl; $ll = ConvertFrom-DUFileTime $_.lastLogonTimestamp; $pw = ConvertFrom-DUFileTime $_.pwdLastSet
            [pscustomobject]@{ Login = $_.sAMAccountName; Name = $_.displayName; UPN = $_.userPrincipalName; Mail = $_.mail; Title = $_.title; Department = $_.department
                Enabled = -not ($uac -band 2); PasswordNeverExpires = [bool]($uac -band 0x10000); LockedOrSmartcard = ''
                LastLogon = $(if ($ll) { $ll.ToString('yyyy-MM-dd') } else { 'nie' }); InactiveDays = $(if ($ll) { [int]($now - $ll).TotalDays } else { $null })
                PasswordSet = $(if ($pw) { $pw.ToString('yyyy-MM-dd') } else { '' }); Created = $(if ($_.whenCreated) { ([datetime]$_.whenCreated).ToString('yyyy-MM-dd') })
                OU = Format-DUDn (Get-DUOuFromDn $_.distinguishedName); Description = $_.description; DN = $_.distinguishedName } } | Sort-Object Login)
    }
    & $sec 'Gruppen' {
        $d.Groups = @(Search-DUAd -Base $dn -Filter '(objectClass=group)' -Props 'sAMAccountName', 'description', 'groupType', 'member', 'distinguishedName', 'managedBy' | ForEach-Object {
            $gt = [int64]$_.groupType
            $scope = if ($gt -band 2) { 'Global' } elseif ($gt -band 4) { 'Lokal (Domäne)' } elseif ($gt -band 8) { 'Universal' } elseif ($gt -band 1) { 'Builtin' } else { '' }
            [pscustomobject]@{ Name = $_.sAMAccountName; Scope = $scope; Type = $(if ($gt -band 0x80000000) { 'Sicherheit' } else { 'Verteiler' }); Members = @($_.member | Where-Object { $_ }).Count
                               MemberNames = (@($_.member | Where-Object { $_ } | ForEach-Object { ($_ -split '(?<!\\),')[0] -replace '^CN=' }) -join '; ')
                               OU = Format-DUDn (Get-DUOuFromDn $_.distinguishedName); Description = $_.description } } | Sort-Object Name)
        $priv = 'Domain Admins', 'Domänen-Admins', 'Enterprise Admins', 'Organisations-Admins', 'Schema Admins', 'Schema-Admins', 'Administrators', 'Administratoren', 'Account Operators', 'Konten-Operatoren', 'Backup Operators', 'Sicherungs-Operatoren', 'Server Operators', 'Server-Operatoren', 'Group Policy Creator Owners', 'Richtlinien-Ersteller-Besitzer', 'DnsAdmins', 'DU-UpdateAdmins'
        $d.PrivilegedGroups = @($d.Groups | Where-Object { $priv -contains $_.Name } | ForEach-Object { [pscustomobject]@{ Group = $_.Name; Count = $_.Members; Members = $_.MemberNames } })
    }
    & $sec 'Computer' {
        $now = Get-Date
        $d.Computers = @(Search-DUAd -Base $dn -Filter '(objectCategory=computer)' -Props 'name', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion', 'userAccountControl', 'lastLogonTimestamp', 'whenCreated', 'distinguishedName', 'description' | ForEach-Object {
            $uac = [int]$_.userAccountControl; $ll = ConvertFrom-DUFileTime $_.lastLogonTimestamp
            [pscustomobject]@{ Name = $_.name; DNSHostName = $_.dNSHostName; OS = $_.operatingSystem; OSVersion = $_.operatingSystemVersion
                Role = $(if ($uac -band 0x2000) { 'DC' } elseif ($_.operatingSystem -like '*Server*') { 'Server' } else { 'Client' }); Enabled = -not ($uac -band 2)
                LastLogon = $(if ($ll) { $ll.ToString('yyyy-MM-dd') } else { 'nie' }); InactiveDays = $(if ($ll) { [int]($now - $ll).TotalDays } else { $null })
                Created = $(if ($_.whenCreated) { ([datetime]$_.whenCreated).ToString('yyyy-MM-dd') }); OU = Format-DUDn (Get-DUOuFromDn $_.distinguishedName); Description = $_.description; DN = $_.distinguishedName } } | Sort-Object Name)
        foreach ($o in @($d.OUs)) {
            $o.Users = @($d.Users | Where-Object { (Get-DUOuFromDn $_.DN) -eq $o.DN }).Count
            $o.Computers = @($d.Computers | Where-Object { (Get-DUOuFromDn $_.DN) -eq $o.DN }).Count
        }
    }
    & $sec 'DHCP' {
        $servers = @(Search-DUAd -Base "CN=NetServices,CN=Services,$conf" -Filter '(objectClass=dHCPClass)' -Props 'name' | ForEach-Object name | Where-Object { $_ -and $_ -ne 'DhcpRoot' })
        if (-not $servers -and $cfg.WakeOnLan.DhcpServer) { $servers = @($cfg.WakeOnLan.DhcpServer) }
        if (-not $servers -and (Get-Service DHCPServer -ErrorAction SilentlyContinue)) { $servers = @($env:COMPUTERNAME) }
        $d.Dhcp = @(foreach ($s in ($servers | Sort-Object -Unique)) {
            $scopes = @(); $leases = @(); $err = ''
            try { $scopes = @(Get-DUDhcpScopeInfo -DhcpServer $s) } catch { $err = $_.Exception.Message }
            try { $leases = @(Get-DUDhcpLease -DhcpServer $s) } catch { if (-not $err) { $err = ($_.Exception.Message -split "`n")[0] } }
            [pscustomobject]@{ Server = $s; Scopes = $scopes; Leases = @($leases | ForEach-Object { [pscustomobject]@{ IP = $_.IPAddress; Name = $_.HostName; Mac = (ConvertTo-DUMac $_.ClientId) } }); Error = $err }
        })
        if (-not $servers) { $warn.Add('DHCP: kein autorisierter Windows-DHCP-Server im AD gefunden (evtl. Router/Firewall).') }
    }
    & $sec 'DNS' {
        $zones = @()
        foreach ($part in "DC=DomainDnsZones,$dn", "DC=ForestDnsZones,$(($dn -split ',' | Where-Object { $_ -like 'DC=*' }) -join ',')", "CN=MicrosoftDNS,CN=System,$dn") {
            try { $zones += @(Search-DUAd -Base $part -Filter '(objectClass=dnsZone)' -Props 'name', 'distinguishedName', 'whenChanged' | Where-Object { $_.name -notlike '..*' -and $_.name -ne 'RootDNSServers' } |
                  ForEach-Object { [pscustomobject]@{ Name = $_.name; Partition = (($part -split ',')[0] -replace '^(DC|CN)='); DN = $_.distinguishedName; Records = 0; Reverse = ($_.name -like '*.arpa') } }) } catch { }
        }
        $recs = @()
        foreach ($z in $zones) {
            $nodes = @(Search-DUAd -Base $z.DN -Scope OneLevel -Filter '(objectClass=dnsNode)' -Props 'name', 'dNSTombstoned' | Where-Object { -not $_.dNSTombstoned })
            $z.Records = $nodes.Count
            if (-not $z.Reverse) {
                foreach ($n in $nodes) {
                    if ($n.name -match '^(@|_|DomainDnsZones|ForestDnsZones)' -or $recs.Count -ge 3000) { continue }
                    $fq = "$($n.name).$($z.Name)"
                    $ip = try { (@([Net.Dns]::GetHostAddresses($fq) | Where-Object AddressFamily -eq 'InterNetwork') | ForEach-Object { $_.ToString() }) -join ', ' } catch { '' }
                    $recs += [pscustomobject]@{ Zone = $z.Name; Name = $n.name; IP = $ip }
                }
            }
        }
        $d.DnsZones = @($zones | Select-Object Name, Partition, Records, Reverse)
        $d.DnsRecords = $recs
        # Details (Zonentyp, Weiterleitungen) vom DNS-Server, falls das Modul dort verfügbar ist
        $pdc = $d.Domain.PdcEmulator
        $blk = { Import-Module DnsServer -ErrorAction Stop; [pscustomobject]@{ Zones = @(Get-DnsServerZone | Select-Object ZoneName, ZoneType, IsDsIntegrated, DynamicUpdate, IsReverseLookupZone); Forwarders = @((Get-DnsServerForwarder).IPAddress | ForEach-Object { [string]$_ }) } }
        $r = @(Invoke-DUOnTargets -ComputerName $pdc -ScriptBlock $blk)[0]
        if ($r.Ok -and $r.Data) {
            $d.DnsForwarders = @($r.Data.Forwarders) -join ', '
            foreach ($z in @($d.DnsZones)) { $x = @($r.Data.Zones | Where-Object ZoneName -eq $z.Name)[0]; if ($x) { $z | Add-Member -NotePropertyName Type -NotePropertyValue ([string]$x.ZoneType) -Force; $z | Add-Member -NotePropertyName DynamicUpdate -NotePropertyValue ([string]$x.DynamicUpdate) -Force } }
        }
        else {
            $d.DnsForwarders = '(nicht ermittelbar: DNS-Modul/WinRM am DC)'
        }
    }
    & $sec 'Zertifizierungsstellen' {
        $base = "CN=Public Key Services,CN=Services,$conf"
        $d.CertificateAuthorities = @(Search-DUAd -Base "CN=Enrollment Services,$base" -Filter '(objectClass=pKIEnrollmentService)' -Props 'name', 'dNSHostName', 'certificateTemplates', 'cACertificate' | ForEach-Object {
            $c = $null; try { $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]$_.cACertificate) } catch { }
            [pscustomobject]@{ Name = $_.name; Host = $_.dNSHostName; Templates = (@($_.certificateTemplates) -join ', '); TemplateCount = @($_.certificateTemplates | Where-Object { $_ }).Count
                               Subject = $(if ($c) { $c.Subject }); ValidUntil = $(if ($c) { $c.NotAfter.ToString('yyyy-MM-dd') }); KeyAlgorithm = $(if ($c) { "$($c.PublicKey.Oid.FriendlyName) $($c.PublicKey.Key.KeySize)" }); Signature = $(if ($c) { $c.SignatureAlgorithm.FriendlyName }) } })
        $pub = @($d.CertificateAuthorities | ForEach-Object { $_.Templates -split ',\s*' } | Where-Object { $_ })
        $d.CertificateTemplates = @(Search-DUAd -Base "CN=Certificate Templates,$base" -Filter '(objectClass=pKICertificateTemplate)' -Props 'name', 'displayName', 'msPKI-Template-Schema-Version', 'whenChanged', 'pKIExtendedKeyUsage' |
            ForEach-Object { [pscustomobject]@{ Name = $_.name; DisplayName = $_.displayName; Version = $_.'msPKI-Template-Schema-Version'; Published = ($pub -contains $_.name); Changed = $(if ($_.whenChanged) { ([datetime]$_.whenChanged).ToString('yyyy-MM-dd') }) } } | Sort-Object @{ e = { -not $_.Published } }, Name)
        $d.RootCAs = @(Search-DUAd -Base "CN=Certification Authorities,$base" -Filter '(objectClass=certificationAuthority)' -Props 'name', 'cACertificate' | ForEach-Object {
            $c = $null; try { $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [byte[]]@($_.cACertificate)[0]) } catch { }
            [pscustomobject]@{ Name = $_.name; ValidUntil = $(if ($c) { $c.NotAfter.ToString('yyyy-MM-dd') }); Thumbprint = $(if ($c) { $c.Thumbprint }) } })
    }
    & $sec 'Exchange/Sonstiges' {
        $d.SchemaVersion = @(Search-DUAd -Base "CN=Schema,$conf" -Scope Base -Props 'objectVersion')[0].objectVersion
        $d.RecycleBin = [bool](@(Search-DUAd -Base "CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,$conf" -Filter '(name=Recycle Bin Feature)' -Props 'msDS-EnabledFeatureBL')[0].'msDS-EnabledFeatureBL')
        $d.LapsSchema = [bool](@(Search-DUAd -Base "CN=Schema,$conf" -Filter '(|(name=ms-LAPS-Password)(name=ms-Mcs-AdmPwd))' -Props 'name').Count)
    }
    }   # Ende AD-Teil (nicht bei -NetworkOnly)
    & $sec 'Netze und Gateways' { $d.Networks = @(Get-DUNetworkList -Sites $d.Sites -Dhcp $d.Dhcp) }
    if (-not $d.Networks) { $d.Networks = @() }
    $fixGw = if ($cfg.Network -and $cfg.Network.SubnetGateway) { $cfg.Network.SubnetGateway } else { @{} }
    foreach ($nw in @($d.Networks)) { if ($fixGw[$nw.Network]) { $nw.Gateway = [string]$fixGw[$nw.Network] } }
    $gwList = { @($d.Networks | ForEach-Object { $_.Gateway -split '\s*,\s*' } | Where-Object { $_ } | Sort-Object -Unique) }
    $gws = & $gwList
    if (-not $NoNetworkScan) {
        & $sec 'Netzwerkscan' {
            $scanNets = if ($Subnet) { @($Subnet) } elseif ($LocalNetworksOnly) { @($d.Networks | Where-Object { $_.Source -like '*Netzwerkkarte*' } | ForEach-Object Network) } else { @($d.Networks | ForEach-Object Network) }
            $script:ddScanNets = @($scanNets)
            foreach ($s in @($Subnet)) { $c = (ConvertTo-DUNetwork $s).Network; if ($c -and @($d.Networks | ForEach-Object Network) -notcontains $c) { $d.Networks = @($d.Networks) + [pscustomobject]@{ Network = $c; Source = 'angegeben'; Gateway = [string]$fixGw[$c] } } }
            Write-DULog "Netzwerkscan: $(@($scanNets).Count) Netze ($(@($scanNets) -join ', ')), Gateways: $($gws -join ', ')"
            # Netze, in denen dieser Server nicht selbst steht: von einem Computer dort scannen lassen (SubnetScan.ps1)
            $far = @(); $byNet = @{}
            if (-not $netOnly) {
                $own = @($d.Networks | Where-Object { $_.Source -like '*Netzwerkkarte*' } | ForEach-Object Network)
                foreach ($s in $scanNets) { $c = (ConvertTo-DUNetwork $s).Network; if ($c -and $own -notcontains $c -and -not @($own | Where-Object { (Test-DUIpInNetwork (($c -split '/')[0]) $_) -or (Test-DUIpInNetwork (($_ -split '/')[0]) $c) }).Count) { $far += $c } }
                $far = @($far | Select-Object -Unique)
            }
            if ($far -and -not ($cfg.Network -and $cfg.Network.SubnetScan -eq $false)) {
                $last = @(); if (Test-Path $file) { try { $last = @((Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json).Network) } catch { } }
                try { foreach ($r in @(Invoke-DUSubnetScan -Network $far -Doc $d -Last $last -Config $cfg)) { $byNet[$r.Network] = $r } }
                catch { $warn.Add("Netzwerkscan aus den Subnetzen: $($_.Exception.Message)"); Write-DULog "Netzwerkscan aus den Subnetzen übersprungen - $($_.Exception.Message)" 'WARN' }
            }
            $done = @($byNet.Values | Where-Object ScannedBy); $rest = @($scanNets | Where-Object { @($done | ForEach-Object Network) -notcontains (ConvertTo-DUNetwork $_).Network })
            foreach ($r in $done) { $nw = @($d.Networks | Where-Object Network -eq $r.Network)[0]; if ($nw -and $r.Gateway) { $nw.Gateway = $r.Gateway } }
            $gwRest = @($gws | Where-Object { $ip = $_; -not @($done | Where-Object { Test-DUIpInNetwork $ip $_.Network }).Count })
            $local = @(if ($rest) { Invoke-DUNetworkScan -Subnet $rest -Gateway $gwRest -Config $cfg -SnmpCommunity $(if ($cfg.Network -and $cfg.Network.SnmpCommunity) { $cfg.Network.SnmpCommunity } else { 'public' }) -NoSnmp:$([bool]($cfg.Network -and $cfg.Network.Snmp -eq $false)) })
            $far1 = @($done | ForEach-Object { $_.Devices }); $farIp = @($far1 | ForEach-Object IP)
            $d.Network = @(@($local | Where-Object { $_ -and $farIp -notcontains $_.IP }) + $far1)
            foreach ($h in @(Repair-DUScanDevice -Device $d.Network -Computer $d.Computers)) { $warn.Add($h) }
            foreach ($nw in @($d.Networks | Where-Object { -not $_.Gateway })) {
                $g = Find-DUProbableGateway -Device @($d.Network | Where-Object Network -eq $nw.Network) -Known @($d.Networks | ForEach-Object { $_.Gateway -split '\s*,\s*' })
                if ($g) { $nw.Gateway = [string]$g.IP; $g.IsGateway = $true; $g.Type = 'Gateway/Router (vermutet)' }
            }
            if ($far) { $d.Network = @($d.Network) + @($far | ForEach-Object { $n = $_; Get-DUSubnetSilentHost -Doc $d -Network $n -Device @($d.Network | Where-Object Network -eq $n) }) }
            foreach ($nw in @($d.Networks)) { $nw | Add-Member -NotePropertyName Scanned -NotePropertyValue ([bool](@($scanNets | ForEach-Object { (ConvertTo-DUNetwork $_).Network }) -contains $nw.Network)) -Force
                $r = $byNet[[string]$nw.Network]
                $nw | Add-Member -NotePropertyName ScannedBy -NotePropertyValue $(if (-not $nw.Scanned) { '' } elseif ($r -and $r.ScannedBy) { $r.ScannedBy } else { [Environment]::MachineName }) -Force
                $nw | Add-Member -NotePropertyName ScanNote -NotePropertyValue $(if ($r) { $r.Note } else { '' }) -Force
            }
        }
    }
    else { $d.Network = @() }
    if ($null -eq $d.Network) { $d.Network = @() }   # Scan gescheitert: Der Grund steht in den Hinweisen
    $gws = & $gwList   # der Scan aus den Subnetzen kann weitere Gateways gefunden haben
    # Netze ergänzen: Anzahl Geräte je Typ, Gateway erreichbar
    foreach ($nw in @($d.Networks)) {
        $g = @($d.Network | Where-Object { Test-DUIpInNetwork $_.IP $nw.Network })
        $gwOk = @(($nw.Gateway -split '\s*,\s*') | Where-Object { $_ } | ForEach-Object { $ip = $_; $x = @($d.Network | Where-Object IP -eq $ip)[0]; if ($x) { "$ip " + $(if ($x.Type -like '*keine Ping*') { '(keine Antwort)' } else { '(erreichbar)' }) } else { "$ip (nicht geprüft)" } })
        $nw | Add-Member -NotePropertyName GatewayStatus -NotePropertyValue ($gwOk -join ', ') -Force
        $nw | Add-Member -NotePropertyName Devices -NotePropertyValue @($g | Where-Object { $_.Type -notlike '*keine Ping*' }).Count -Force
        if (-not ($nw.PSObject.Properties.Name -contains 'Scanned')) { $nw | Add-Member -NotePropertyName Scanned -NotePropertyValue $false -Force }
        foreach ($p in 'ScannedBy', 'ScanNote') { if (-not ($nw.PSObject.Properties.Name -contains $p)) { $nw | Add-Member -NotePropertyName $p -NotePropertyValue '' -Force } }
    }
    $d.Gateways = @(foreach ($ip in $gws) {
        $x = @($d.Network | Where-Object IP -eq $ip)[0]
        [pscustomobject]@{ IP = $ip; Name = $(if ($x) { $x.Name } else { '' }); Mac = $(if ($x) { $x.Mac } else { '' }); OpenPorts = $(if ($x) { $x.OpenPorts } else { '' })
                           Reachable = $(if ($x) { $x.Type -notlike '*keine Ping*' } else { $null }); Networks = (@($d.Networks | Where-Object { ($_.Gateway -split '\s*,\s*') -contains $ip } | ForEach-Object Network) -join ', ')
                           Source = (@($d.Networks | Where-Object { ($_.Gateway -split '\s*,\s*') -contains $ip } | ForEach-Object { $_.Source -split '; ' }) | Sort-Object -Unique) -join '; ' }
    })
    # Netzwerkgeräte mit AD abgleichen; dieser Computer wird markiert (Self)
    $ownIps = @(try { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop | ForEach-Object { @($_.IPAddress) } | Where-Object { $_ -match '^\d+\.' } } catch { })
    foreach ($n in @($d.Network)) {
        $self = $ownIps -contains [string]$n.IP
        $n | Add-Member -NotePropertyName Self -NotePropertyValue $self -Force
        if ($self -and -not $n.IsGateway) { if (-not $n.Name) { $n.Name = $env:COMPUTERNAME }; if ($n.Type -notlike 'Windows*') { $n.Type = 'Windows (dieser Computer)' } }
        $short = ($n.Name -split '\.')[0]
        $c = @($d.Computers | Where-Object { $_.Name -eq $short })[0]
        $n | Add-Member -NotePropertyName InAD -NotePropertyValue ([bool]$c) -Force
        if ($c -and -not $n.IsGateway) { $n | Add-Member -NotePropertyName Role -NotePropertyValue $c.Role -Force; if ($c.Role -eq 'DC') { $n.Type = 'Domänencontroller' } elseif ($n.Type -like '*keine Ping*' -or ($n.Type -eq 'NAS' -and [string]$c.OS -notlike 'Windows*')) { } elseif ($c.Role -eq 'Server') { $n.Type = 'Windows-Server' } elseif ($n.Type -like 'Windows*' -or $n.Type -like 'unbekannt*' -or [string]$c.OS -like 'Windows*') { $n.Type = 'Windows-Client' } }
        elseif (-not $c) { $n | Add-Member -NotePropertyName Role -NotePropertyValue '' -Force }
    }
    # Änderungserkennung gegenüber dem letzten Scan und den bekannten Geräten
    $d.Changes = @()
    if (-not $NoNetworkScan -and @($d.Network).Count) {
        & $sec 'Änderungserkennung' {
            $old = @()
            if (Test-Path $file) { try { $prev = Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json; $old = @($prev.Network | Where-Object { $ip = $_.IP; @($script:ddScanNets | Where-Object { Test-DUIpInNetwork $ip $_ }).Count }) } catch { } }
            $d.Changes = @(Update-DUNetworkChanges -New $d.Network -Old $old -Config $cfg | ForEach-Object { $_ })   # flach speichern (Funktion liefert ein Array als ein Objekt)
        }
    }
    elseif (Test-Path $file) { try { $d.Changes = @((Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json).Changes | ForEach-Object { $_ }) } catch { } }
    $d.Warnings = @($warn)
    $obj = [pscustomobject]$d
    $obj | ConvertTo-Json -Depth 6 | Set-Content -Path $file -Encoding UTF8
    if ($netOnly) { Write-DULog "Netzwerkscan erfasst: $(@($d.Network).Count) Geräte in $(@($d.Networks).Count) Netzen$(if ($warn.Count) { ", $($warn.Count) Hinweise" })" 'OK' }
    else { Write-DULog ("Doku erfasst: {0} DCs, {1} OUs, {2} Benutzer, {3} Gruppen, {4} Computer, {5} GPOs, {6} DNS-Zonen, {7} CAs, {8} Netzwerkgeräte{9}" -f @($d.DomainControllers).Count, @($d.OUs).Count, @($d.Users).Count, @($d.Groups).Count, @($d.Computers).Count, @($d.Gpos).Count, @($d.DnsZones).Count, @($d.CertificateAuthorities).Count, @($d.Network).Count, $(if ($warn.Count) { ", $($warn.Count) Hinweise" })) 'OK' }
    Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Get-DUDocTopologySvg {
    param($Doc)
    $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $rows = New-Object System.Collections.Generic.List[object]
    $rows.Add(@([pscustomobject]@{ T = "Domäne $($Doc.Domain.Name)"; S = "Gesamtstruktur $($Doc.Forest.Name)"; S2 = "Ebene $($Doc.Domain.DomainMode)"; C = '#1F4E79' }))
    $dcs = @($Doc.DomainControllers | ForEach-Object { $r = @(); if ($_.FSMO) { $r += 'FSMO: ' + (($_.FSMO -replace 'SchemaRole', 'Schema' -replace 'NamingRole', 'Naming' -replace 'PdcRole', 'PDC' -replace 'RidRole', 'RID' -replace 'InfrastructureRole', 'Infra')) }
        [pscustomobject]@{ T = "DC $(($_.Name -split '\.')[0])"; S = "$($_.IP)  Standort $($_.Site)"; S2 = ($r -join ''); C = '#2B579A' } })
    if ($dcs) { $rows.Add($dcs) }
    $srvNames = @($Doc.Computers | Where-Object Role -eq 'Server' | ForEach-Object Name)
    $srv = @($srvNames | Select-Object -First 7 | ForEach-Object { $n = $_; $nd = @($Doc.Network | Where-Object { ($_.Name -split '\.')[0] -eq $n })[0]; $c = @($Doc.Computers | Where-Object Name -eq $n)[0]
        [pscustomobject]@{ T = "Server $n"; S = $(if ($nd) { $nd.IP } else { 'nicht im Scan' }); S2 = ([string]$c.OS -replace 'Windows Server', 'WS'); C = '#5B7DB1' } })
    if ($srvNames.Count -gt 7) { $srv += [pscustomobject]@{ T = "+ $($srvNames.Count - 7) weitere Server"; S = ''; S2 = ''; C = '#5B7DB1' } }
    $ca = @($Doc.CertificateAuthorities | ForEach-Object { [pscustomobject]@{ T = "CA $($_.Name)"; S = $_.Host; S2 = "gültig bis $($_.ValidUntil)"; C = '#7B5EA7' } })
    $dh = @($Doc.Dhcp | ForEach-Object { [pscustomobject]@{ T = "DHCP $(($_.Server -split '\.')[0])"; S = "$(@($_.Scopes).Count) Bereiche"; S2 = "$(@($_.Leases).Count) Leases"; C = '#2E7D32' } })
    $svc = @($srv) + @($ca) + @($dh)
    if ($svc) { $rows.Add($svc) }
    # Gateways (hervorgehoben) und Netze
    $gwb = @($Doc.Gateways | ForEach-Object { [pscustomobject]@{ T = "Gateway $($_.IP)"; S = $(if ($_.Name) { $_.Name } else { $_.Source }); S2 = "$(if ($_.Reachable -eq $false) { 'keine Antwort' } elseif ($_.Reachable) { 'erreichbar' } else { 'nicht geprüft' }) - $($_.Networks)"; C = '#C62828' } })
    if ($gwb) { $rows.Add($gwb) }
    $nets = @($Doc.Networks | Select-Object -First 8 | ForEach-Object {
        $nw = $_.Network; $g = @($Doc.Network | Where-Object { $_.Network -eq $nw -and $_.Type -notlike '*keine Ping*' })
        [pscustomobject]@{ T = "Netz $nw"; S = "GW $(if ($_.Gateway) { $_.Gateway } else { '-' })  |  $(if ($_.Scanned) { "$($g.Count) Geräte" } else { 'nicht gescannt' })"
                           S2 = "$(@($g | Where-Object Type -eq 'Windows-Client').Count) Clients, $(@($g | Where-Object { $_.Type -like '*Server*' -or $_.Type -eq 'Domänencontroller' }).Count) Server, $(@($g | Where-Object Type -eq 'Drucker').Count) Drucker"; C = '#B26A00' } })
    if (@($Doc.Networks).Count -gt 8) { $nets += [pscustomobject]@{ T = "+ $(@($Doc.Networks).Count - 8) weitere Netze"; S = ''; S2 = ''; C = '#B26A00' } }
    if (-not $nets -and @($Doc.Network).Count) {
        $nets = @($Doc.Network | Group-Object { ($_.IP -split '\.')[0..2] -join '.' } | ForEach-Object { [pscustomobject]@{ T = "Netz $($_.Name).0/24"; S = "$($_.Count) Geräte"; S2 = ''; C = '#B26A00' } })
    }
    if ($nets) { $rows.Add($nets) }
    $bw = 250; $bh = 58; $gx = 18; $gy = 46
    $maxN = ($rows | ForEach-Object { @($_).Count } | Measure-Object -Maximum).Maximum
    $W = [math]::Max(700, $maxN * ($bw + $gx) + $gx); $H = $rows.Count * ($bh + $gy) + 10
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("<svg xmlns='http://www.w3.org/2000/svg' width='$W' height='$H' viewBox='0 0 $W $H' style='max-width:100%;height:auto;font-family:Segoe UI,Arial'>")
    $prevY = $null
    for ($i = 0; $i -lt $rows.Count; $i++) {
        $r = @($rows[$i]); $n = $r.Count
        $y = 5 + $i * ($bh + $gy)
        $x0 = ($W - ($n * ($bw + $gx) - $gx)) / 2
        if ($null -ne $prevY) {
            $busY = $y - $gy / 2
            [void]$sb.Append("<line x1='$($W/2)' y1='$($prevY + $bh)' x2='$($W/2)' y2='$busY' stroke='#8899AA' stroke-width='2'/>")
            if ($n -gt 1) { [void]$sb.Append("<line x1='$($x0 + $bw/2)' y1='$busY' x2='$($x0 + ($n-1)*($bw+$gx) + $bw/2)' y2='$busY' stroke='#8899AA' stroke-width='2'/>") }
        }
        for ($k = 0; $k -lt $n; $k++) {
            $b = $r[$k]; $x = $x0 + $k * ($bw + $gx)
            if ($null -ne $prevY) { [void]$sb.Append("<line x1='$($x + $bw/2)' y1='$($y - $gy/2)' x2='$($x + $bw/2)' y2='$y' stroke='#8899AA' stroke-width='2'/>") }
            [void]$sb.Append("<rect x='$x' y='$y' width='$bw' height='$bh' rx='6' fill='$($b.C)'/>")
            [void]$sb.Append("<text x='$($x+8)' y='$($y+18)' fill='white' font-size='13' font-weight='600'>$(& $enc ($b.T.Substring(0, [math]::Min(34, $b.T.Length))))</text>")
            [void]$sb.Append("<text x='$($x+8)' y='$($y+34)' fill='#E8EEF6' font-size='11'>$(& $enc ([string]$b.S).Substring(0, [math]::Min(42, ([string]$b.S).Length)))</text>")
            [void]$sb.Append("<text x='$($x+8)' y='$($y+48)' fill='#E8EEF6' font-size='11'>$(& $enc ([string]$b.S2).Substring(0, [math]::Min(42, ([string]$b.S2).Length)))</text>")
        }
        $prevY = $y
    }
    [void]$sb.Append('</svg>')
    $sb.ToString()
}

function Export-DUDomainDoc {
    <#
    .SYNOPSIS  Dokumentation von Netzwerk und Domäne als HTML (mit Topologie-Grafik, OU-Baum und Diagrammen), PDF, CSV-Paket und JSON.
    .PARAMETER Refresh  Vorher neu erfassen (sonst gespeicherter Stand).
    .EXAMPLE   Export-DUDomainDoc -Refresh -Format Html,Pdf,Csv -Open
    #>
    [CmdletBinding()]
    param([switch]$Refresh, [switch]$NoNetworkScan, [switch]$LocalNetworksOnly, [string[]]$Subnet, [ValidateSet('Html', 'Pdf', 'Csv', 'Json')][string[]]$Format = @('Html', 'Pdf', 'Csv'),
          [string]$Path, [switch]$Open, [string]$ConfigPath, [hashtable]$Config)
    $cfg = if ($Config) { $Config } elseif ($ConfigPath) { Import-DUConfig -Path $ConfigPath } else { Import-DUConfig }
    $doc = if ($Refresh) { Get-DUDomainDoc -Config $cfg -NoNetworkScan:$NoNetworkScan -LocalNetworksOnly:$LocalNetworksOnly -Subnet $Subnet } else { Get-DUDomainDoc -Config $cfg -Cached }
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Dokumentation_{0}_{1}" -f ($doc.Domain.Name -replace '[^\w\.-]'), (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $files = @()
    $csv = { param($rows, $name) $f = Join-Path $Path "$name.csv"; @($rows | Where-Object { $_ }) | Export-Csv -Path $f -Delimiter ';' -NoTypeInformation -Encoding UTF8; $f }
    if ('Csv' -in $Format) {
        $files += & $csv @($doc.DomainControllers) '01_Domaenencontroller'
        $files += & $csv @($doc.Sites) '02_Standorte'
        $files += & $csv @($doc.OUs | Select-Object Path, Name, Users, Computers, Gpos, BlockInheritance, Description, DN) '03_OUs'
        $files += & $csv @($doc.Gpos) '04_GPOs'
        $files += & $csv @($doc.Users | Select-Object Login, Name, UPN, Mail, Department, Title, Enabled, LastLogon, InactiveDays, PasswordSet, PasswordNeverExpires, Created, OU, Description) '05_Benutzer'
        $files += & $csv @($doc.Groups) '06_Gruppen'
        $files += & $csv @($doc.PrivilegedGroups) '07_Privilegierte_Gruppen'
        $files += & $csv @($doc.Computers | Select-Object Name, DNSHostName, Role, OS, OSVersion, Enabled, LastLogon, InactiveDays, Created, OU, Description) '08_Computer'
        $files += & $csv @(foreach ($s in @($doc.Dhcp)) { foreach ($x in @($s.Scopes)) { [pscustomobject]@{ Server = $s.Server; Bereich = $x.Scope; Maske = $x.Mask; Gateway = $x.Router; Status = $x.State; Name = $x.Name; Kommentar = $x.Comment } } }) '09_DHCP_Bereiche'
        $files += & $csv @(foreach ($s in @($doc.Dhcp)) { foreach ($x in @($s.Leases)) { [pscustomobject]@{ Server = $s.Server; IP = $x.IP; Name = $x.Name; MAC = $x.Mac } } }) '10_DHCP_Leases'
        $files += & $csv @($doc.DnsZones) '11_DNS_Zonen'
        $files += & $csv @($doc.DnsRecords) '12_DNS_Eintraege'
        $files += & $csv @($doc.CertificateAuthorities) '13_Zertifizierungsstellen'
        $files += & $csv @($doc.CertificateTemplates) '14_Zertifikatvorlagen'
        $files += & $csv @($doc.Network | Select-Object Network, IP, Name, Mac, Vendor, Type, Model, Serial, PageCount, Supplies, SnmpLocation, IsGateway, InAD, OpenPorts, Services, @{ n = 'WebUrl'; e = { (Get-DUWebUrl -IP $_.IP -OpenPorts $_.OpenPorts) -join ' ' } }) '15_Netzwerkgeraete'
        $files += & $csv @($doc.Networks | Select-Object Network, Source, Gateway, GatewayStatus, Scanned, ScannedBy, Devices, ScanNote) '16_Netze'
        $files += & $csv @($doc.Gateways | Select-Object IP, Name, Mac, Reachable, Networks, Source, OpenPorts) '17_Gateways'
        $files += & $csv @($doc.Changes | Select-Object Time, Kind, IP, Name, Mac, Vendor, Type, Detail) '18_Aenderungen'
    }
    if ('Json' -in $Format) { $f = Join-Path $Path 'Dokumentation.json'; $doc | ConvertTo-Json -Depth 6 | Set-Content -Path $f -Encoding UTF8; $files += $f }
    if ('Html' -in $Format -or 'Pdf' -in $Format) {
        $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
        $tbl = { param($rows, $cols, $heads)
            $rows = @($rows | Where-Object { $_ })
            if (-not $rows.Count) { return '<p class="m">keine Daten</p>' }
            if (-not $heads) { $heads = $cols }
            $h = '<table><tr>' + (($heads | ForEach-Object { "<th>$(& $enc $_)</th>" }) -join '') + '</tr>'
            foreach ($r in $rows) { $h += '<tr>' + (($cols | ForEach-Object { $v = $r.$_; if ($v -is [bool]) { $v = if ($v) { 'ja' } else { 'nein' } }; "<td>$(& $enc $v)</td>" }) -join '') + '</tr>' }
            $h + '</table>' }
        $bars = { param([object[]]$items)   # Name, Wert, Farbe
            $max = [math]::Max(1, ($items | Measure-Object V -Maximum).Maximum)
            $h = '<table class="bars">'
            foreach ($i in $items) { $w = [int](300 * $i.V / $max); $h += "<tr><td>$(& $enc $i.N)</td><td><span class='b' style='width:$($w)px;background:$($i.C)'></span> $($i.V)</td></tr>" }
            $h + '</table>' }
        $web = { param($ip, $ports) (@(Get-DUWebUrl -IP $ip -OpenPorts $ports) | ForEach-Object { $lbl = if ($_ -match '^(https?)://[^/]+?(:\d+)?/$') { $Matches[1] + $Matches[2] } else { $_ }; "<a href='$(& $enc $_)' target='_blank'>$(& $enc $lbl)</a>" }) -join ' ' }
        $u = @($doc.Users); $c = @($doc.Computers)
        $kpi = [ordered]@{ 'DCs' = @($doc.DomainControllers).Count; 'OUs' = @($doc.OUs).Count; 'Benutzer' = $u.Count; 'Gruppen' = @($doc.Groups).Count; 'Computer' = $c.Count
                           'GPOs' = @($doc.Gpos).Count; 'DNS-Zonen' = @($doc.DnsZones).Count; 'DHCP-Leases' = (@($doc.Dhcp | ForEach-Object { @($_.Leases).Count }) | Measure-Object -Sum).Sum; 'CAs' = @($doc.CertificateAuthorities).Count; 'Netze' = @($doc.Networks).Count; 'Gateways' = @($doc.Gateways).Count; 'Geräte im Netz' = @($doc.Network | Where-Object { $_.Type -notlike '*keine Ping*' }).Count }
        $sb = New-Object Text.StringBuilder
        [void]$sb.Append(@"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Dokumentation $(& $enc $doc.Domain.Name)</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222;font-size:13px}h1{color:#1f4e79;margin-bottom:0}h2{background:#1f4e79;color:#fff;padding:6px 10px;margin-top:30px}h3{color:#1f4e79;margin:16px 0 4px}
table{border-collapse:collapse;margin:4px 0 10px}td,th{border:1px solid #ccc;padding:3px 7px;text-align:left;vertical-align:top}th{background:#eef3f8}.m{color:#888}
.kpi{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0}.kpi div{background:#fff;border:1px solid #d0d7e2;border-left:5px solid #2b579a;padding:8px 14px;min-width:95px}.kpi b{display:block;font-size:22px;color:#1f4e79}
.bars{border:none}.bars td{border:none;padding:2px 8px 2px 0}.b{display:inline-block;height:12px;vertical-align:middle}
ul.tree,ul.tree ul{list-style:none;margin:0;padding-left:18px}ul.tree li{position:relative;padding:2px 0 2px 12px;border-left:1px solid #9ab}ul.tree li:before{content:'';position:absolute;left:0;top:11px;width:10px;border-top:1px solid #9ab}
.ou{font-weight:600;color:#1f4e79}.cnt{color:#555;font-size:12px}.gpo{display:inline-block;background:#e8f0e0;border:1px solid #b5d19b;border-radius:3px;padding:0 4px;margin-left:4px;font-size:11px}
.toc a{margin-right:12px}tr.gw td{background:#FFEBEE;font-weight:600}.gwbox{display:inline-block;vertical-align:top;border:2px solid #C62828;border-radius:6px;padding:6px 12px;margin:0 8px 8px 0;background:#FFF5F5}.gwbox b{color:#C62828;font-size:16px}.warn{background:#fff4e5;border:1px solid #f0c36d;padding:6px 10px}
@media print{body{margin:0;font-size:10px}h2{page-break-before:always;print-color-adjust:exact;-webkit-print-color-adjust:exact}table{font-size:9px}tr{page-break-inside:avoid}.toc{display:none}
.b,.kpi div,.gpo,th,svg{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A4 landscape;margin:10mm}
</style></head><body><h1>Dokumentation Netzwerk &amp; Domäne $(& $enc $doc.Domain.Name)</h1>
<p class="m">Stand $(& $enc $(if ($doc.Collected -is [datetime]) { $doc.Collected.ToString('dd.MM.yyyy HH:mm') } else { ([string]$doc.Collected -replace 'T', ' ') })) - erfasst von $(& $enc $doc.CollectedBy) - erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit DomainUpdate</p>
<p class="toc"><a href="#top">Übersicht</a><a href="#plan">Netzwerkplan</a><a href="#dom">Domäne</a><a href="#ou">OU-Struktur</a><a href="#gpo">GPOs</a><a href="#usr">Benutzer</a><a href="#grp">Gruppen</a><a href="#cmp">Computer</a><a href="#dhcp">DHCP</a><a href="#dns">DNS</a><a href="#pki">Zertifikate</a><a href="#gw">Netze &amp; Gateways</a><a href="#net">Netzwerk-Scan</a></p>
<div class="kpi">$(($kpi.Keys | ForEach-Object { "<div><b>$($kpi[$_])</b>$(& $enc $_)</div>" }) -join '')</div>
"@)
        if (@($doc.Warnings).Count) { [void]$sb.Append("<div class='warn'><b>Hinweise bei der Erfassung:</b><br>$((@($doc.Warnings) | ForEach-Object { & $enc $_ }) -join '<br>')</div>") }
        [void]$sb.Append("<h2 id='top'>Übersicht / Aufbau</h2>" + (Get-DUDocTopologySvg $doc))
        # Netzwerkplan (grafisch) direkt nach der Übersicht - eigene Seite im PDF
        [void]$sb.Append("<h2 id='plan' style='page-break-before:always'>Netzwerkplan</h2>")
        if (@($doc.Network).Count) {
            try {
                $svgPlan = ConvertTo-DUNetworkMapSvg -Topology (Get-DUNetworkTopology -Doc $doc -Known @(Get-DUKnownDevice -Config $cfg))
                [void]$sb.Append("<p class='m'>Internet, Gateways und je Netz die Geräte nach Art (Server, Arbeitsplätze, Drucker, Netzwerk, WLAN, NAS, Sonstige). Status aus dem Netzwerkscan vom $(& $enc $doc.Collected): grün erreichbar, orange neu, rot unbekannt, grau nicht mehr erreichbar.</p><div class='plan' style='page-break-inside:auto'>$svgPlan</div>")
            }
            catch { Write-DULog "Netzwerkplan: $($_.Exception.Message)" 'WARN'; [void]$sb.Append("<p class='m' style='color:#C62828'>Der Netzwerkplan konnte nicht erstellt werden: $(& $enc $_.Exception.Message)</p>") }
        }
        else { [void]$sb.Append("<p class='m'>Kein Netzwerkscan in dieser Erfassung - für den Netzwerkplan die Erfassung <b>mit</b> Netzwerkscan ausführen (Netzwerk › Netzwerk &amp; Domäne erfassen).</p>") }
        # Domäne
        $f = $doc.Forest; $dm = $doc.Domain; $pp = $doc.PasswordPolicy
        $kv = [ordered]@{ 'Gesamtstruktur' = "$($f.Name) (Ebene $($f.ForestMode))"; 'Domäne' = "$($dm.Name) / NetBIOS $($dm.NetBIOS) (Ebene $($dm.DomainMode))"; 'Schema-Master' = $f.SchemaMaster; 'Domänennamen-Master' = $f.NamingMaster
            'PDC-Emulator' = $dm.PdcEmulator; 'RID-Master' = $dm.RidMaster; 'Infrastruktur-Master' = $dm.InfrastructureMaster; 'Globale Kataloge' = (@($f.GlobalCatalogs) -join ', ')
            'Schema-Version' = $doc.SchemaVersion; 'AD-Papierkorb' = $(if ($doc.RecycleBin) { 'aktiv' } else { 'nicht aktiv' }); 'LAPS-Schema' = $(if ($doc.LapsSchema) { 'vorhanden' } else { 'nicht vorhanden' })
            'DNS-Weiterleitungen' = $doc.DnsForwarders
            'Kennwortrichtlinie' = "min. $($pp.MinLength) Zeichen, max. Alter $($pp.MaxAgeDays) Tage, Historie $($pp.History), Komplexität $(if ($pp.Complexity) { 'ja' } else { 'nein' }), Sperre nach $($pp.LockoutThreshold) Fehlversuchen ($($pp.LockoutMinutes) min)"
            'Computer-Beitrittskontingent' = $pp.MachineAccountQuota }
        [void]$sb.Append("<h2 id='dom'>Domäne, Rollen und Standorte</h2><table>" + (($kv.Keys | ForEach-Object { "<tr><th>$(& $enc $_)</th><td>$(& $enc $kv[$_])</td></tr>" }) -join '') + '</table>')
        [void]$sb.Append('<h3>Domänencontroller</h3>' + (& $tbl $doc.DomainControllers @('Name', 'IP', 'Site', 'OS', 'GlobalCatalog', 'FSMO') @('Name', 'IP', 'Standort', 'Betriebssystem', 'GC', 'FSMO-Rollen')))
        [void]$sb.Append('<h3>Standorte und Subnetze</h3>' + (& $tbl $doc.Sites @('Name', 'Subnets', 'Servers') @('Standort', 'Subnetze', 'Server')))
        if (@($doc.Trusts).Count) { [void]$sb.Append('<h3>Vertrauensstellungen</h3>' + (& $tbl $doc.Trusts @('Partner', 'Direction', 'Type') @('Partner', 'Richtung', 'Typ'))) }
        if (@($doc.FineGrainedPolicies).Count) { [void]$sb.Append('<h3>Abweichende Kennwortrichtlinien (PSO)</h3>' + (& $tbl $doc.FineGrainedPolicies @('Name', 'Precedence', 'MinLength', 'AppliesTo') @('Name', 'Rang', 'Min. Länge', 'gilt für'))) }
        # OU-Baum
        $ous = @($doc.OUs | Sort-Object Path)
        $tree = '<ul class="tree">'; $depth = -1
        foreach ($o in @($ous | Sort-Object @{ e = { if ($_.Depth -eq 0) { '' } else { $_.Path } } })) {
            $dd = [int]$o.Depth
            if ($dd -gt $depth) { if ($depth -ge 0) { $tree += '<ul>' * ($dd - $depth) } }
            elseif ($dd -lt $depth) { $tree += '</li>' + ('</ul></li>' * ($depth - $dd)) }
            elseif ($depth -ge 0) { $tree += '</li>' }
            $g = @(([string]$o.Gpos) -split ';\s*' | Where-Object { $_ } | ForEach-Object { "<span class='gpo'>$(& $enc $_)</span>" }) -join ''
            $tree += "<li><span class='ou'>$(& $enc $(if ($dd -eq 0) { $o.Path } else { $o.Name }))</span> <span class='cnt'>$($o.Users) Benutzer, $($o.Computers) Computer$(if ($o.BlockInheritance) { ', Vererbung blockiert' })</span>$g"
            $depth = $dd
        }
        if ($depth -ge 0) { $tree += '</li>' + ('</ul></li>' * $depth) }
        $tree += '</ul>'
        [void]$sb.Append("<h2 id='ou'>OU-Struktur (mit verknüpften GPOs)</h2>$tree")
        [void]$sb.Append("<h2 id='gpo'>Gruppenrichtlinien</h2>" + (& $tbl $doc.Gpos @('Name', 'Status', 'LinkedTo', 'Created', 'Changed') @('GPO', 'Status', 'verknüpft mit', 'erstellt', 'geändert')))
        # Benutzer
        $inact = @($u | Where-Object { $_.Enabled -and ($null -eq $_.InactiveDays -or $_.InactiveDays -gt 90) }).Count
        [void]$sb.Append("<h2 id='usr'>Benutzer</h2>" + (& $bars @(
            [pscustomobject]@{ N = 'aktiv'; V = @($u | Where-Object Enabled).Count; C = '#43A047' }, [pscustomobject]@{ N = 'deaktiviert'; V = @($u | Where-Object { -not $_.Enabled }).Count; C = '#9E9E9E' }
            [pscustomobject]@{ N = 'aktiv, > 90 Tage nicht angemeldet'; V = $inact; C = '#F9A825' }, [pscustomobject]@{ N = 'Kennwort läuft nie ab'; V = @($u | Where-Object { $_.Enabled -and $_.PasswordNeverExpires }).Count; C = '#E53935' })))
        [void]$sb.Append('<h3>Privilegierte Gruppen</h3>' + (& $tbl $doc.PrivilegedGroups @('Group', 'Count', 'Members') @('Gruppe', 'Anzahl', 'Mitglieder')))
        [void]$sb.Append('<h3>Alle Benutzer</h3>' + (& $tbl $u @('Login', 'Name', 'Enabled', 'LastLogon', 'PasswordSet', 'PasswordNeverExpires', 'Department', 'OU') @('Login', 'Name', 'aktiv', 'letzte Anmeldung', 'Kennwort gesetzt', 'läuft nie ab', 'Abteilung', 'OU')))
        [void]$sb.Append("<h2 id='grp'>Gruppen</h2>" + (& $tbl $doc.Groups @('Name', 'Scope', 'Type', 'Members', 'MemberNames', 'OU', 'Description') @('Gruppe', 'Bereich', 'Typ', 'Anzahl', 'Mitglieder', 'OU', 'Beschreibung')))
        # Computer
        $osG = @($c | Group-Object { if ($_.OS) { $_.OS } else { '(unbekannt)' } } | Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ N = $_.Name; V = $_.Count; C = $(if ($_.Name -like '*Server*') { '#2B579A' } else { '#5B9BD5' }) } })
        [void]$sb.Append("<h2 id='cmp'>Computer</h2><h3>Betriebssysteme</h3>" + (& $bars $osG))
        [void]$sb.Append('<h3>Alle Computerkonten</h3>' + (& $tbl $c @('Name', 'Role', 'OS', 'OSVersion', 'Enabled', 'LastLogon', 'OU') @('Name', 'Rolle', 'Betriebssystem', 'Version', 'aktiv', 'letzte Anmeldung', 'OU')))
        # DHCP
        [void]$sb.Append("<h2 id='dhcp'>DHCP</h2>")
        if (-not @($doc.Dhcp).Count) { [void]$sb.Append('<p class="m">Kein Windows-DHCP-Server im AD autorisiert (DHCP evtl. auf Router/Firewall).</p>') }
        foreach ($s in @($doc.Dhcp)) {
            [void]$sb.Append("<h3>Server $(& $enc $s.Server)$(if ($s.Error) { ' - ' + (& $enc $s.Error) })</h3>" + (& $tbl $s.Scopes @('Scope', 'Mask', 'Router', 'State', 'Name', 'Comment') @('Bereich', 'Maske', 'Gateway (Router)', 'Status', 'Name', 'Kommentar')))
            [void]$sb.Append((& $tbl @($s.Leases | Sort-Object { [version]$_.IP }) @('IP', 'Name', 'Mac') @('IP', 'Name', 'MAC')))
        }
        # DNS
        [void]$sb.Append("<h2 id='dns'>DNS</h2>" + (& $tbl $doc.DnsZones @('Name', 'Partition', 'Type', 'DynamicUpdate', 'Reverse', 'Records') @('Zone', 'gespeichert in', 'Typ', 'dyn. Update', 'Reverse', 'Einträge')))
        [void]$sb.Append('<h3>Hosteinträge (aufgelöst)</h3>' + (& $tbl @($doc.DnsRecords) @('Zone', 'Name', 'IP')))
        # PKI
        [void]$sb.Append("<h2 id='pki'>Zertifizierungsstellen</h2>" + (& $tbl $doc.CertificateAuthorities @('Name', 'Host', 'ValidUntil', 'KeyAlgorithm', 'Signature', 'TemplateCount') @('CA', 'Server', 'gültig bis', 'Schlüssel', 'Signatur', 'veröff. Vorlagen')))
        [void]$sb.Append('<h3>Vertrauenswürdige Stammzertifizierungsstellen (AD)</h3>' + (& $tbl $doc.RootCAs @('Name', 'ValidUntil', 'Thumbprint') @('Name', 'gültig bis', 'Fingerabdruck')))
        [void]$sb.Append('<h3>Zertifikatvorlagen</h3>' + (& $tbl $doc.CertificateTemplates @('DisplayName', 'Name', 'Version', 'Published', 'Changed') @('Vorlage', 'Name', 'Schema', 'veröffentlicht', 'geändert')))
        # Netze & Gateways
        [void]$sb.Append("<h2 id='gw'>Netze und Gateways</h2>")
        if (@($doc.Gateways).Count) {
            [void]$sb.Append('<div>' + ((@($doc.Gateways) | ForEach-Object { "<div class='gwbox'><b>Gateway $(& $enc $_.IP)</b><br>$(& $enc $(if ($_.Name) { $_.Name } else { '(kein DNS-Name)' }))<br>MAC $(& $enc $_.Mac)<br>Netze: $(& $enc $_.Networks)<br>Quelle: $(& $enc $_.Source)<br>Status: $(if ($_.Reachable -eq $false) { '<span style=''color:#C62828''>keine Ping-Antwort</span>' } elseif ($_.Reachable) { 'erreichbar' } else { 'nicht geprüft' })$(if ($_.OpenPorts) { "<br>offene Ports: $(& $enc $_.OpenPorts)" })$(if (Get-DUWebUrl -IP $_.IP -OpenPorts $_.OpenPorts) { "<br>Weboberfläche: $(& $web $_.IP $_.OpenPorts)" })</div>" }) -join '') + '</div>')
        }
        else { [void]$sb.Append('<p class="m">Kein Gateway ermittelt.</p>') }
        [void]$sb.Append('<h3>Bekannte Netze (Netzwerkkarten, AD-Standorte, DHCP-Bereiche, Routen)</h3>' + (& $tbl $doc.Networks @('Network', 'Source', 'GatewayStatus', 'Scanned', 'ScannedBy', 'Devices', 'ScanNote') @('Netz', 'Quelle', 'Gateway', 'gescannt', 'gescannt von', 'Geräte', 'Hinweis')))
        # Netzwerk-Scan je Netz
        $nt = @($doc.Network | Group-Object Type | Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ N = $_.Name; V = $_.Count; C = $(if ($_.Name -like 'Gateway*') { '#C62828' } else { '#B26A00' }) } })
        [void]$sb.Append("<h2 id='net'>Netzwerk-Scan</h2>" + (& $bars $nt))
        $byNet = @($doc.Network | Group-Object { if ($_.Network) { $_.Network } else { '(außerhalb der gescannten Netze)' } } | Sort-Object Name)
        foreach ($grp in $byNet) {
            $nwInfo = @($doc.Networks | Where-Object Network -eq $grp.Name)[0]
            [void]$sb.Append("<h3>Netz $(& $enc $grp.Name)$(if ($nwInfo.Gateway) { ' - Gateway ' + (& $enc $nwInfo.Gateway) }) ($($grp.Count) Geräte)</h3>")
            $rowsN = @($grp.Group | Sort-Object { try { [version]$_.IP } catch { [version]'0.0.0.0' } })
            $h = '<table><tr><th>IP</th><th>Name</th><th>MAC / Hersteller</th><th>Gerätetyp</th><th>Modell / Seriennr.</th><th>im AD</th><th>Dienste</th><th>Weboberfläche</th></tr>'
            foreach ($r in $rowsN) {
                $svc = if ($r.Services) { $r.Services } else { $r.OpenPorts }
                $mod = (@($r.Model, $(if ($r.Serial) { "SN $($r.Serial)" }), $(if ($null -ne $r.PageCount -and "$($r.PageCount)" -ne '') { "$($r.PageCount) Seiten" }), $r.Supplies) | Where-Object { $_ }) -join '<br>'
                $h += "<tr$(if ($r.IsGateway) { " class='gw'" })><td>$(& $enc $r.IP)</td><td>$(& $enc $r.Name)</td><td>$(& $enc $r.Mac)$(if ($r.Vendor) { '<br><span class=''m''>' + (& $enc $r.Vendor) + '</span>' })</td><td>$(& $enc $r.Type)</td><td>$(($mod -split '<br>' | ForEach-Object { & $enc $_ }) -join '<br>')</td><td>$(if ($r.InAD) { 'ja' } else { 'nein' })</td><td>$(& $enc $svc)</td><td>$(& $web $r.IP $r.OpenPorts)</td></tr>"
            }
            [void]$sb.Append($h + '</table>')
        }
        if (-not $byNet) { [void]$sb.Append('<p class="m">Kein Netzwerkscan durchgeführt.</p>') }
        $prn = @($doc.Network | Where-Object { $_.Supplies -or $_.Serial })
        if ($prn) {
            [void]$sb.Append('<h3>Drucker (SNMP): Verbrauchsmaterial und Zähler</h3>' + (& $tbl $prn @('IP', 'Name', 'Model', 'Serial', 'PageCount', 'Supplies', 'SnmpLocation') @('IP', 'Name', 'Modell', 'Seriennummer', 'Seitenzähler', 'Verbrauchsmaterial', 'Standort')))
        }
        $chg = @($doc.Changes | Where-Object { $_ })
        [void]$sb.Append('<h3>Änderungen seit dem letzten Scan</h3>')
        if ($chg) { [void]$sb.Append((& $tbl $chg @('Kind', 'IP', 'Name', 'Mac', 'Vendor', 'Type', 'Detail') @('Änderung', 'IP', 'Name', 'MAC', 'Hersteller', 'Typ', 'Details'))) }
        else { [void]$sb.Append('<p class="m">Keine Änderungen (oder erster Scan = Ausgangsstand).</p>') }
        $nad = @($doc.Network | Where-Object { -not $_.InAD -and -not $_.IsGateway })
        if ($nad) { [void]$sb.Append("<p class='m'>$($nad.Count) Geräte im Netz sind nicht im AD (Drucker, Netzwerkgeräte, fremde Geräte) - bitte prüfen.</p>") }
        [void]$sb.Append('</body></html>')
        $html = Join-Path $Path 'Dokumentation.html'
        [IO.File]::WriteAllText($html, $sb.ToString(), (New-Object Text.UTF8Encoding($true)))
        if ('Html' -in $Format) { $files += $html }
        if ('Pdf' -in $Format) {
            $pdfOk = $false
            try { $files += (ConvertTo-DUPdf -HtmlPath $html -PdfPath (Join-Path $Path 'Dokumentation.pdf')).FullName; $pdfOk = $true } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' }
            if ('Html' -notin $Format) { if ($pdfOk) { Remove-Item -LiteralPath $html -Force -ErrorAction SilentlyContinue } else { $files += $html } }
        }
    }
    Write-DULog "Dokumentation exportiert: $(@($files).Count) Dateien in $Path" 'OK'
    if ($Open) { $h = Join-Path $Path 'Dokumentation.html'; $pf = Join-Path $Path 'Dokumentation.pdf'
        if ('Html' -notin $Format -and (Test-Path $pf)) { Start-Process $pf } elseif (Test-Path $h) { Start-Process $h } else { Start-Process explorer.exe -ArgumentList "`"$Path`"" } }
    Get-Item $Path
}
