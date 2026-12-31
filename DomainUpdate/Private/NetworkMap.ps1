# =============================================================================
# DomainUpdate - Netzwerkplan (v4.1): grafische Darstellung Internet > Gateways > Netze > Geräte
# Grundlage: letzte Erfassung "Netzwerk & Domäne" (Netzwerkscan), bekannte Geräte, Änderungen.
# =============================================================================

$script:DUNetCats = [ordered]@{
    Server    = @{ Label = 'Server / DCs';               Emoji = '&#x1F5A5;';  Color = '#2B579A'; Glyph = 0xE977 }
    Clients   = @{ Label = 'Arbeitsplätze';              Emoji = '&#x1F4BB;'; Color = '#00838F'; Glyph = 0xE7F8 }
    Drucker   = @{ Label = 'Drucker';                    Emoji = '&#x1F5A8;';  Color = '#6D4C41'; Glyph = 0xE749 }
    Netzwerk  = @{ Label = 'Switches / Router / Firewall'; Emoji = '&#x1F500;'; Color = '#5E35B1'; Glyph = 0xE968 }
    WLAN      = @{ Label = 'WLAN-Access-Points';         Emoji = '&#x1F4F6;'; Color = '#7B1FA2'; Glyph = 0xE701 }
    NAS       = @{ Label = 'NAS / Speicher';             Emoji = '&#x1F4BE;'; Color = '#37474F'; Glyph = 0xEDA2 }
    Sonstige  = @{ Label = 'Sonstige Geräte';            Emoji = '&#x1F4DF;'; Color = '#546E7A'; Glyph = 0xE950 }
}
# Neue/unbekannte Geräte bleiben in ihrer Gruppe und werden mit Warnsymbol + Punkt markiert (Filter "nur neue/unbekannte").

function Get-DUNetworkCategory($Device) {
    # Einordnung nach Rolle, erkanntem Typ, Name, Modell (SNMP), MAC-Hersteller und offenen Ports
    $t = [string]$Device.Type
    $x = "$($Device.Name) $($Device.Model) $($Device.Vendor) $t"
    $ports = @(([string]$Device.OpenPorts) -split '\s*,\s*' | Where-Object { $_ })
    if ($Device.Role -in 'DC', 'Server' -or $t -match 'Domänencontroller|Windows-Server') { return 'Server' }
    if ($x -match '(?i)\b(iDRAC|iLO|XClarity|IPMI|BMC)\b') { return 'Server' }
    if ($Device.Role -ne 'Client' -and $t -notmatch '^Windows-Client|dieser Computer' -and "$($Device.Vendor) $($Device.Model)" -match $script:DUNasRx) { return 'NAS' }   # NAS geben sich mit Dateifreigabe als Windows aus
    if ($Device.Role -eq 'Client' -or $t -match '^Windows') { if ($t -match 'Server') { return 'Server' }; return 'Clients' }
    if ($t -match 'Drucker' -or $ports -contains '9100' -or $ports -contains '631' -or $ports -contains '515' -or
        $x -match '(?i)printing|printer|drucker|kyocera|ecosys|taskalfa|brother|^BRN[0-9A-F]{6}|\bBRN|laserjet|officejet|deskjet|pagewide|lexmark|ricoh|aficio|canon|imagerunner|i-sensys|epson|workforce|xerox|versalink|konica|bizhub|oki(data)?\b|sharp mx|^KM[0-9A-F]{6}\b|^NPI[0-9A-F]{6}|^HP[0-9A-F]{6}\b') { return 'Drucker' }
    if ($t -eq 'NAS' -or $x -match '(?i)\bNAS\d*\b|^NAS|synology|diskstation|rackstation|qnap|readynas|truenas|freenas|my ?cloud|terramaster|linkstation|terastation|asustor') { return 'NAS' }
    if ($x -match '(?i)\bEAP\d|^EAP|\bUAP\b|^U6-|^U7-|access ?point|\bWAP\d|\bWAX\d|aruba instant|\bIAP-|airos|unifi ap|^AP[-_ ]|omada.*eap|lancom l-\d|fritz[!. ]?repeater|\bMR\d{2}\b') { return 'WLAN' }
    if ($t -match 'Netzwerkgerät \(Switch|Gateway|Router|Firewall' -or
        $x -match '(?i)switch|\bT?L?-?SG\d|jetstream|\bGS\d{3}|\bXS\d{3}|\bUSW\b|^USW|edgeswitch|procurve|aruba|catalyst|cisco|meraki|mikrotik|routeros|fortigate|fortinet|sophos|pfsense|opnsense|lancom|draytek|vigor|fritz|zyxel|ubiquiti|unifi|edgerouter|netgear|juniper|hpe? officeconnect|dlink|d-link') { return 'Netzwerk' }
    # SSH mit Weboberfläche haben auch Linux-Server und Virtualisierungshosts: ohne Hinweis auf ein Netzwerkgerät nicht als Switch führen
    if (([string]$Device.Name -split '\.')[0] -match '(?i)(host|srv|server|esxi?|pve|proxmox)[-_]?\d*$') { return 'Server' }
    if ($t -match 'Netzwerkgerät' -and $t -notmatch 'Linux') { return 'Netzwerk' }
    if ($t -match 'NAS/Linux') { return 'NAS' }
    'Sonstige'
}

function Get-DUNetworkTopology {
    <#
    .SYNOPSIS  Baut aus der letzten Erfassung (Get-DUDomainDoc -Cached) den Netzwerkplan: Gateways, je Netz die Geräte nach Art, mit Status.
    .OUTPUTS   Created, Domain, Gateways[], Subnets[] (Network, Gateway, Scanned, Count, Groups = Server/Clients/Drucker/Netzwerk/Sonstige/Neu)
    #>
    [CmdletBinding()] param([Parameter(Mandatory)]$Doc, [object[]]$Known = @())
    $kn = @{}; foreach ($k in @($Known)) { if ($k.Key) { $kn[[string]$k.Key] = $k } }
    $changes = @($Doc.Changes | ForEach-Object { $_ })   # ältere Erfassungen speicherten die Liste verschachtelt
    $chg = @{}; foreach ($c in $changes) { if ($c.IP) { $chg[[string]$c.IP] = [string]$c.Kind } }
    $key = { param($d) if ($d.Mac -and $d.Mac -notmatch '^(00-){5}00$') { 'MAC:' + ([string]$d.Mac).ToUpper() } else { 'IP:' + $d.IP } }
    $devs = New-Object System.Collections.Generic.List[object]
    foreach ($n in @($Doc.Network | Where-Object { $_ -and -not $_.IsGateway })) {
        $k = & $key $n; $e = $kn[$k]; $ck = $chg[[string]$n.IP]; $mine = [bool]$n.InAD -or [bool]$n.Self
        # freigegeben (bekannt) hat Vorrang vor "neu seit dem letzten Scan"
        $status = if ([string]$n.Type -like '*keine Ping*') { 'Offline' } elseif ($e -and $e.Approved) { 'Online' } elseif ($ck -like 'NEU*' -or $ck -like 'Neu*') { 'Neu' } elseif ($n.Self) { 'Online' } elseif (-not $mine -and $e -and -not $e.Approved) { 'Unbekannt' } elseif (-not $mine -and -not $e -and @($Known).Count) { 'Unbekannt' } else { 'Online' }
        $cat = Get-DUNetworkCategory $n
        $devs.Add([pscustomobject]@{ Name = $(if ($n.Name -like '*.repeater') { [string]$n.Name } elseif ($n.Name) { ([string]$n.Name -split '\.')[0] } else { '' }); Fqdn = [string]$n.Name; IP = [string]$n.IP; Mac = [string]$n.Mac; Vendor = [string]$n.Vendor; Type = [string]$n.Type
            Model = [string]$n.Model; Category = $cat; RealCategory = (Get-DUNetworkCategory $n); Status = $status; InAD = [bool]$n.InAD; Self = [bool]$n.Self; WebUrl = [string]$n.WebUrl; Network = [string]$n.Network; Supplies = [string]$n.Supplies; Note = $(if ($e) { [string]$e.Note } else { '' }); Change = [string]$ck })
    }
    # Geräte, die beim letzten Scan noch da waren, jetzt aber nicht
    foreach ($c in @($changes | Where-Object { $_.Kind -eq 'nicht mehr erreichbar' })) {
        if (@($devs | Where-Object IP -eq $c.IP).Count) { continue }
        $devs.Add([pscustomobject]@{ Name = $(if ($c.Name) { ([string]$c.Name -split '\.')[0] } else { '' }); Fqdn = [string]$c.Name; IP = [string]$c.IP; Mac = [string]$c.Mac; Vendor = [string]$c.Vendor; Type = [string]$c.Type; Model = ''
            Category = (Get-DUNetworkCategory $c); RealCategory = (Get-DUNetworkCategory $c); Status = 'Offline'; InAD = $false; Self = $false; WebUrl = ''; Network = ''; Supplies = ''; Note = ''; Change = 'nicht mehr erreichbar' })
    }
    $ipNum = { param($ip) try { $b = ([Net.IPAddress]$ip).GetAddressBytes(); [uint32]$b[0] * 16777216 + [uint32]$b[1] * 65536 + [uint32]$b[2] * 256 + $b[3] } catch { 0 } }
    $nets = @($Doc.Networks | Where-Object { $_.Network })
    foreach ($d in $devs) { if (-not $d.Network) { $d.Network = [string]@($nets | Where-Object { Test-DUIpInNetwork $d.IP $_.Network } | ForEach-Object Network)[0] } }
    $names = @(@($nets | ForEach-Object Network) + @($devs | Where-Object { $_.Network } | ForEach-Object Network) | Select-Object -Unique)
    $subs = foreach ($nw in $names) {
        $info = @($nets | Where-Object Network -eq $nw)[0]
        $g = [ordered]@{}; foreach ($cat in $script:DUNetCats.Keys) { $g[$cat] = @($devs | Where-Object { $_.Network -eq $nw -and $_.Category -eq $cat } | Sort-Object { & $ipNum $_.IP }) }
        [pscustomobject]@{ Network = $nw; Gateway = [string]$info.Gateway; Source = [string]$info.Source; ScannedBy = [string]$info.ScannedBy; Note = [string]$info.ScanNote; Scanned = $(if ($info -and $null -ne $info.Scanned) { [bool]$info.Scanned } else { $true }); Count = @($devs | Where-Object Network -eq $nw).Count; Groups = $g }
    }
    $rest = @($devs | Where-Object { -not $_.Network })
    if ($rest) { $g = [ordered]@{}; foreach ($cat in $script:DUNetCats.Keys) { $g[$cat] = @($rest | Where-Object Category -eq $cat) }
        $subs = @($subs) + [pscustomobject]@{ Network = 'ohne Netzzuordnung'; Gateway = ''; Source = ''; ScannedBy = ''; Note = ''; Scanned = $true; Count = $rest.Count; Groups = $g } }
    $gws = @(foreach ($g in @($Doc.Gateways)) { $x = @($Doc.Network | Where-Object IP -eq $g.IP)[0]
        [pscustomobject]@{ IP = [string]$g.IP; Name = [string]$g.Name; Status = $(if ($g.Reachable -eq $false) { 'Offline' } elseif ($g.Reachable) { 'Online' } else { 'Unbekannt' }); Networks = [string]$g.Networks; Vendor = $(if ($x) { [string]$x.Vendor } else { '' }); WebUrl = $(if ($x) { [string]$x.WebUrl } else { '' }); Model = $(if ($x) { [string]$x.Model } else { '' }) } })
    [pscustomobject]@{ Created = $Doc.Collected; Domain = [string]$Doc.Domain.Name; NetworkOnly = [bool]$Doc.NetworkOnly; Gateways = $gws; Subnets = @($subs | Where-Object { $_.Count -or $_.Gateway }); Devices = $devs.ToArray() }
}

function ConvertTo-DUNetworkMapSvg {
    # Netzwerkplan als SVG (für HTML/PDF): Internet oben, Gateways, darunter je Netz ein Kasten mit Spalten je Geräteart
    param([Parameter(Mandatory)]$Topology, [int]$MaxPerGroup = 40)
    $enc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
    $cut = { param($t, $n) $t = [string]$t; if ($t.Length -gt $n) { $t.Substring(0, $n - 1) + '…' } else { $t } }
    $stc = @{ Online = '#43A047'; Offline = '#9E9E9E'; Neu = '#E65100'; Unbekannt = '#E53935' }
    $cats = @($script:DUNetCats.Keys); $cw = 196; $gap = 10; $th = 34; $pad = 14
    $W = $pad * 2 + $cats.Count * ($cw + $gap) - $gap + 20
    $sb = New-Object Text.StringBuilder
    $y = 10; $cx = $W / 2
    # Internet
    [void]$sb.Append("<ellipse cx='$cx' cy='$($y + 24)' rx='90' ry='24' fill='#E3F2FD' stroke='#1565C0' stroke-width='2'/><text x='$cx' y='$($y + 30)' text-anchor='middle' font-size='15' font-weight='600' fill='#1565C0'>☁ Internet</text>")
    $y += 48
    $gws = @($Topology.Gateways); $gw = 230
    if ($gws) {
        $x0 = $cx - ($gws.Count * ($gw + 16) - 16) / 2
        [void]$sb.Append("<line x1='$cx' y1='$y' x2='$cx' y2='$($y + 16)' stroke='#8899AA' stroke-width='2'/>")
        if ($gws.Count -gt 1) { [void]$sb.Append("<line x1='$($x0 + $gw / 2)' y1='$($y + 16)' x2='$($x0 + ($gws.Count - 1) * ($gw + 16) + $gw / 2)' y2='$($y + 16)' stroke='#8899AA' stroke-width='2'/>") }
        for ($i = 0; $i -lt $gws.Count; $i++) { $g = $gws[$i]; $x = $x0 + $i * ($gw + 16)
            [void]$sb.Append("<line x1='$($x + $gw / 2)' y1='$($y + 16)' x2='$($x + $gw / 2)' y2='$($y + 28)' stroke='#8899AA' stroke-width='2'/>")
            [void]$sb.Append("<rect x='$x' y='$($y + 28)' width='$gw' height='46' rx='6' fill='#C62828'/><circle cx='$($x + $gw - 12)' cy='$($y + 40)' r='5' fill='$($stc[$g.Status])' stroke='white'/>")
            [void]$sb.Append("<text x='$($x + 8)' y='$($y + 46)' fill='white' font-size='13' font-weight='600'>&#x1F310; Gateway $(& $enc $g.IP)</text><text x='$($x + 8)' y='$($y + 64)' fill='#FFEBEE' font-size='11'>$(& $enc (& $cut "$($g.Name) $($g.Vendor)".Trim() 38))</text>") }
        $y += 74
    }
    foreach ($s in @($Topology.Subnets)) {
        $max = 0; foreach ($c in $cats) { $max = [math]::Max($max, [math]::Min(@($s.Groups[$c]).Count, $MaxPerGroup + 1)) }
        $bh = 46 + 24 + [math]::Max(1, $max) * ($th + 6) + $pad
        [void]$sb.Append("<line x1='$cx' y1='$y' x2='$cx' y2='$($y + 20)' stroke='#8899AA' stroke-width='2'/>")
        $y += 20
        [void]$sb.Append("<rect x='$pad' y='$y' width='$($W - 2 * $pad)' height='$bh' rx='8' fill='#FAFBFD' stroke='#B26A00' stroke-width='2'/>")
        [void]$sb.Append("<text x='$($pad + 12)' y='$($y + 24)' font-size='15' font-weight='600' fill='#B26A00'>Netz $(& $enc $s.Network)</text><text x='$($pad + 12)' y='$($y + 40)' font-size='11' fill='#666'>Gateway $(if ($s.Gateway) { & $enc $s.Gateway } else { '-' }) · $($s.Count) Geräte$(if (-not $s.Scanned) { ' · nicht gescannt' } elseif ($s.ScannedBy) { " · gescannt von $(& $enc $s.ScannedBy)" })$(if ($s.Note) { " · $(& $enc (& $cut $s.Note 190))" })</text>")
        for ($ci = 0; $ci -lt $cats.Count; $ci++) {
            $c = $cats[$ci]; $meta = $script:DUNetCats[$c]; $list = @($s.Groups[$c]); $x = $pad + 10 + $ci * ($cw + $gap); $yy = $y + 50
            [void]$sb.Append("<text x='$x' y='$($yy + 12)' font-size='12' font-weight='600' fill='$($meta.Color)'>$($meta.Emoji) $(& $enc $meta.Label) ($($list.Count))</text>")
            $yy += 20
            $k = 0
            foreach ($d in $list) {
                if ($k -ge $MaxPerGroup) { [void]$sb.Append("<text x='$($x + 4)' y='$($yy + 20)' font-size='11' fill='#666'>+ $($list.Count - $MaxPerGroup) weitere</text>"); break }
                $fill = if ($d.Status -eq 'Offline') { '#EEEEEE' } else { 'white' }
                [void]$sb.Append("<rect x='$x' y='$yy' width='$cw' height='$th' rx='4' fill='$fill' stroke='$($meta.Color)' stroke-width='1.2'/><rect x='$x' y='$yy' width='4' height='$th' fill='$($meta.Color)'/>")
                [void]$sb.Append("<circle cx='$($x + $cw - 10)' cy='$($yy + 10)' r='5' fill='$($stc[$d.Status])'/>")
                $nm = if ($d.Name) { $d.Name } elseif ($d.Vendor) { $d.Vendor } else { $d.Type }; if ($d.Self) { $nm = "$nm (dieser PC)" }
                $sub = "$($d.IP)$(if ($d.Status -in 'Neu', 'Unbekannt' -and -not $d.Model) { " · $($d.Vendor)" } elseif ($d.Model) { " · $($d.Model)" } elseif ($d.Vendor -and $d.Name) { " · $($d.Vendor)" })"
                [void]$sb.Append("<text x='$($x + 10)' y='$($yy + 14)' font-size='12' font-weight='600' fill='#222'>$(& $enc (& $cut $nm 24))</text><text x='$($x + 10)' y='$($yy + 28)' font-size='10' fill='#555'>$(& $enc (& $cut $sub 34))</text>")
                $yy += $th + 6; $k++
            }
        }
        $y += $bh
    }
    $y += 34
    $lg = "<g font-size='11' fill='#444'><circle cx='$($pad + 8)' cy='$($y - 14)' r='5' fill='$($stc.Online)'/><text x='$($pad + 18)' y='$($y - 10)'>erreichbar</text><circle cx='$($pad + 98)' cy='$($y - 14)' r='5' fill='$($stc.Neu)'/><text x='$($pad + 108)' y='$($y - 10)'>neu seit letztem Scan</text><circle cx='$($pad + 248)' cy='$($y - 14)' r='5' fill='$($stc.Unbekannt)'/><text x='$($pad + 258)' y='$($y - 10)'>unbekannt (nicht freigegeben$(if (-not $Topology.NetworkOnly) { ', nicht im AD' }))</text><circle cx='$($pad + 518)' cy='$($y - 14)' r='5' fill='$($stc.Offline)'/><text x='$($pad + 528)' y='$($y - 10)'>nicht mehr erreichbar</text></g>"
    "<svg xmlns='http://www.w3.org/2000/svg' width='$W' height='$y' viewBox='0 0 $W $y' style='max-width:100%;height:auto;font-family:Segoe UI,Segoe UI Emoji,Arial'>" + $sb.ToString() + $lg + '</svg>'
}

function Test-DUPing {
    <# .SYNOPSIS  Schneller Ping vieler Adressen parallel (für den Live-Status im Netzwerkplan). #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$IP, [int]$TimeoutMs = 800)
    $jobs = foreach ($a in @($IP | Where-Object { $_ } | Sort-Object -Unique)) { $p = New-Object Net.NetworkInformation.Ping; [pscustomobject]@{ IP = $a; P = $p; T = $p.SendPingAsync($a, $TimeoutMs) } }
    foreach ($j in @($jobs)) { $ok = $false; try { [void]$j.T.Wait($TimeoutMs + 500); $ok = $j.T.Status -eq 'RanToCompletion' -and $j.T.Result.Status -eq 'Success' } catch { }; $j.P.Dispose(); [pscustomobject]@{ IP = $j.IP; Online = $ok } }
}

function Export-DUNetworkMap {
    <#
    .SYNOPSIS  Netzwerkplan als HTML/PDF aus der letzten Erfassung "Netzwerk & Domäne" (Lokal-Update-Tool: letzter Netzwerkscan).
    .EXAMPLE   Export-DUNetworkMap -Format Html,Pdf -Open
    #>
    [CmdletBinding()] param([ValidateSet('Html', 'Pdf')][string[]]$Format = @('Html'), [string]$Path, [switch]$Open, [string]$ConfigPath, [hashtable]$Config, [object]$Doc, [object[]]$Known)
    $cfg = Get-DUConfigOrDefault $Config $ConfigPath
    if (-not $Doc) { $Doc = Get-DUDomainDoc -Cached -Config $cfg; if (-not $Doc) { throw $(if (Test-DULokal) { 'Noch kein Netzwerkscan vorhanden: zuerst "Netzwerk scannen" (Get-DUDomainDoc).' } else { 'Noch keine Erfassung vorhanden: zuerst "Netzwerk & Domäne erfassen (inkl. Netzwerkscan)".' }) } }
    if ($null -eq $Known) { $Known = @(Get-DUKnownDevice -Config $cfg) }
    $t = Get-DUNetworkTopology -Doc $Doc -Known $Known
    if (-not $Path) { $Path = Join-Path $cfg.Reporting.OutputPath ("Netzwerkplan_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmm')) }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $enc = { param($x) [Net.WebUtility]::HtmlEncode([string]$x) }
    $html = @"
<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>Netzwerkplan</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:20px;color:#222}h1{color:#1f4e79;margin-bottom:2px}.m{color:#777;font-size:12px}
@media print{body{margin:0}svg{print-color-adjust:exact;-webkit-print-color-adjust:exact}}@page{size:A3 landscape;margin:8mm}</style></head><body>
<h1>Netzwerkplan $(& $enc $t.Domain)</h1><p class="m">Stand der Erfassung: $(& $enc $t.Created) · erstellt $(Get-Date -Format 'dd.MM.yyyy HH:mm') mit $(& $enc $script:DUProductName) · $(@($t.Devices).Count) Geräte in $(@($t.Subnets).Count) Netzen</p>
$(ConvertTo-DUNetworkMapSvg -Topology $t)
</body></html>
"@
    $hf = Join-Path $Path 'Netzwerkplan.html'; [IO.File]::WriteAllText($hf, $html, (New-Object Text.UTF8Encoding($true)))
    $files = @(); if ('Html' -in $Format) { $files += $hf }
    if ('Pdf' -in $Format) { try { $files += (ConvertTo-DUPdf -HtmlPath $hf -PdfPath (Join-Path $Path 'Netzwerkplan.pdf')).FullName } catch { Write-DULog "PDF: $($_.Exception.Message)" 'WARN' } }
    if ($Open) { $o = @($files)[0]; if ($o) { Start-Process $o } }
    Get-Item -LiteralPath $Path
}
